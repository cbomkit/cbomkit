/*
 * CBOMkit
 * Copyright (C) 2024 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.ibm.usecases.scanning.saga;

import app.bootstrap.core.cqrs.ICommand;
import app.bootstrap.core.cqrs.ICommandBus;
import app.bootstrap.core.cqrs.ProcessManager;
import app.bootstrap.core.ddd.IRepository;
import com.github.packageurl.PackageURL;
import com.ibm.domain.scanning.Commit;
import com.ibm.domain.scanning.GitUrl;
import com.ibm.domain.scanning.LanguageScan;
import com.ibm.domain.scanning.Scan;
import com.ibm.domain.scanning.ScanId;
import com.ibm.domain.scanning.ScanMetadata;
import com.ibm.domain.scanning.errors.ScanResultForLanguageAlreadyExists;
import com.ibm.infrastructure.errors.EntityNotFoundById;
import com.ibm.infrastructure.scanning.IScanConfiguration;
import com.ibm.usecases.scanning.commands.CloneGitRepositoryCommand;
import com.ibm.usecases.scanning.commands.IdentifyPackageFolderCommand;
import com.ibm.usecases.scanning.commands.IndexModulesCommand;
import com.ibm.usecases.scanning.commands.RequestScanCommand;
import com.ibm.usecases.scanning.commands.ResolvePurlCommand;
import com.ibm.usecases.scanning.commands.ScanCommand;
import com.ibm.usecases.scanning.errors.GitCloneFailed;
import com.ibm.usecases.scanning.errors.GitCloneResultNotAvailable;
import com.ibm.usecases.scanning.errors.NoCommitProvided;
import com.ibm.usecases.scanning.errors.NoGitUrlSpecifiedForScan;
import com.ibm.usecases.scanning.errors.NoIndexForProject;
import com.ibm.usecases.scanning.errors.NoProjectDirectoryProvided;
import com.ibm.usecases.scanning.errors.NoPurlSpecifiedForScan;
import com.ibm.usecases.scanning.errors.PurlResolutionFailed;
import com.ibm.usecases.scanning.services.git.CloneResultDTO;
import com.ibm.usecases.scanning.services.git.GitService;
import com.ibm.usecases.scanning.services.pkg.MavenPackageFinderService;
import com.ibm.usecases.scanning.services.pkg.PypiPackageFinderService;
import com.ibm.usecases.scanning.services.resolve.GithubPurlResolver;
import com.ibm.usecases.scanning.services.resolve.PurlResolver;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.nio.file.Path;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.apache.commons.io.FileUtils;
import org.pqca.errors.CBOMSerializationFailed;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.IndexingService;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.csharp.CSharpIndexService;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.indexing.python.PythonIndexService;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.Language;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.ScannerService;
import org.pqca.scanning.csharp.CSharpScannerService;
import org.pqca.scanning.java.JavaScannerService;
import org.pqca.scanning.python.PythonScannerService;

public final class ScanProcessManager extends ProcessManager<ScanId, Scan> {

    @Nonnull private final ScanId scanId;
    @Nonnull private final IProgressDispatcher progressDispatcher;
    @Nonnull private final String baseCloneDirPath;

    @Nullable private File projectDirectory;
    @Nonnull private final Map<Language, List<ProjectModule>> index;
    @Nullable private final String javaJarsDirPath;

    public ScanProcessManager(
            @Nonnull ScanId scanId,
            @Nonnull ICommandBus commandBus,
            @Nonnull IRepository<ScanId, Scan> repository,
            @Nonnull IProgressDispatcher progressDispatcher,
            @Nonnull IScanConfiguration iScanConfiguration) {
        super(commandBus, repository);
        this.scanId = scanId;
        this.progressDispatcher = progressDispatcher;
        this.baseCloneDirPath = iScanConfiguration.getBaseCloneDirPath();
        this.index = new EnumMap<>(Language.class);
        this.javaJarsDirPath = iScanConfiguration.getJavaDependencyJARSPath();
    }

    @Override
    public void handle(@Nonnull ICommand command) throws Exception {
        switch (command) {
            case ResolvePurlCommand resolvePurlCommand ->
                    this.handleResolvePurlCommand(resolvePurlCommand);
            case CloneGitRepositoryCommand cloneGitRepositoryCommand ->
                    this.handleCloneGitRepositoryCommand(cloneGitRepositoryCommand);
            case IdentifyPackageFolderCommand identifyPackageFolderCommand ->
                    this.handleSetPackageFolderCommand(identifyPackageFolderCommand);
            case IndexModulesCommand indexModulesCommand ->
                    this.handleIndexModulesCommand(indexModulesCommand);
            case ScanCommand scanCommand -> this.handleScanCommand(scanCommand);
            default -> {
                // nothing
            }
        }
    }

    private void handleResolvePurlCommand(@Nonnull ResolvePurlCommand command) throws Exception {
        if (this.scanId != command.id()) {
            return;
        }
        final Optional<Scan> possibleScan = this.repository.read(command.id());
        final Scan scan = possibleScan.orElseThrow(() -> new EntityNotFoundById(command.id()));
        final PackageURL purl =
                scan.getPurl().orElseThrow(() -> new NoPurlSpecifiedForScan(scanId));

        try {
            // local-only: deps.dev lookup removed, only pkg:github PURLs can be resolved
            if (!purl.getType().equals(PackageURL.StandardTypes.GITHUB)) {
                throw new PurlResolutionFailed(
                        purl.getCoordinates(),
                        new UnsupportedOperationException(
                                "Only pkg:github PURLs are supported in local-only mode"));
            }
            final PurlResolver resolver = new GithubPurlResolver();
            final GitUrl gitUrl = resolver.resolve(purl);

            // update aggregate
            scan.setResolvedGitUrl(gitUrl);

            if (purl.getType().equals(PackageURL.StandardTypes.GITHUB)) {
                scan.setCommitHash(new Commit(purl.getVersion()));
                this.progressDispatcher.send(
                        new ProgressMessage(ProgressMessageType.REVISION_HASH, purl.getVersion()));

                if (purl.getSubpath() != null) {
                    scan.setPackageFolder(Path.of(purl.getSubpath()));
                }
            }

            this.repository.save(scan);

            this.commandBus.send(
                    new CloneGitRepositoryCommand(command.id(), command.credentials()));
        } catch (Exception e) {
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.ERROR, e.getMessage()));
            this.compensate(command.id());
            throw e;
        }
    }

    private void handleCloneGitRepositoryCommand(@Nonnull CloneGitRepositoryCommand command)
            throws Exception {
        if (this.scanId != command.id()) {
            return;
        }
        final Optional<Scan> possibleScan = this.repository.read(command.id());
        final Scan scan = possibleScan.orElseThrow(() -> new EntityNotFoundById(command.id()));
        final GitUrl gitUrl =
                scan.getGitUrl().orElseThrow(() -> new NoGitUrlSpecifiedForScan(command.id()));
        try {
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.GITURL, gitUrl.value()));
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.BRANCH, scan.getRevision().value()));

            // clone git repository
            final GitService gitService =
                    new GitService(
                            this.progressDispatcher, this.baseCloneDirPath, command.credentials());
            final CloneResultDTO cloneResultDTO =
                    gitService.clone(gitUrl, scan.getRevision(), scan.getCommit().orElse(null));
            this.projectDirectory = cloneResultDTO.directory();
            // update aggregate
            if (scan.getCommit().isEmpty()) {
                this.progressDispatcher.send(
                        new ProgressMessage(
                                ProgressMessageType.REVISION_HASH, cloneResultDTO.commit().hash()));
                scan.setCommitHash(cloneResultDTO.commit());
            }
            this.repository.save(scan);
            // set subfolder
            this.commandBus.send(new IdentifyPackageFolderCommand(command.id()));
        } catch (GitCloneFailed gitCloneFailed) {
            // if previous attempted failed with `main`, try `master`
            if (scan.getRevision().equals(Scan.REVISION_MAIN)) {
                // delete old aggregate
                this.repository.delete(scanId);
                // emit new scan command with `master` branch
                this.commandBus.send(
                        new RequestScanCommand(
                                this.scanId,
                                gitUrl.value(),
                                "master",
                                scan.getPackageFolder().map(Path::toString).orElse(null),
                                command.credentials()));
            } else {
                this.progressDispatcher.send(
                        new ProgressMessage(
                                ProgressMessageType.ERROR, gitCloneFailed.getMessage()));
                this.compensate(command.id());
                throw gitCloneFailed;
            }
        } catch (Exception e) {
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.ERROR, e.getMessage()));
            this.compensate(command.id());
            throw e;
        }
    }

    private void handleSetPackageFolderCommand(@Nonnull IdentifyPackageFolderCommand command)
            throws Exception {
        if (this.scanId != command.id()) {
            return;
        }

        try {
            final Optional<Scan> possibleScan = this.repository.read(command.id());
            final Scan scan = possibleScan.orElseThrow(() -> new EntityNotFoundById(command.id()));
            final File dir =
                    Optional.ofNullable(this.projectDirectory)
                            .orElseThrow(GitCloneResultNotAvailable::new);
            // Determine source code location related to PURL in a repository with multiple
            // projects/packages/modules
            final Optional<PackageURL> optionalPackageURL = scan.getPurl();
            if (optionalPackageURL.isPresent()) {
                final PackageURL purl = optionalPackageURL.get();
                Optional<Path> packagePath = Optional.empty();
                if (purl.getType().equals(PackageURL.StandardTypes.MAVEN)) {
                    // java
                    packagePath = new MavenPackageFinderService(dir).findPackage(purl);
                } else if (purl.getType().equals(PackageURL.StandardTypes.PYPI)) {
                    // python
                    packagePath = new PypiPackageFinderService(dir).findPackage(purl);
                }
                // update aggregate
                if (packagePath.isPresent()) {
                    scan.setPackageFolder(packagePath.get());
                    this.repository.save(scan);
                    // send data to frontend
                    this.progressDispatcher.send(
                            new ProgressMessage(
                                    ProgressMessageType.FOLDER, packagePath.get().toString()));
                }
            }
            // start indexing
            this.commandBus.send(new IndexModulesCommand(command.id()));
        } catch (Exception e) {
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.ERROR, e.getMessage()));
            this.compensate(command.id());
            throw e;
        }
    }

    private void handleIndexModulesCommand(@Nonnull IndexModulesCommand command) throws Exception {
        if (this.scanId != command.id()) {
            return;
        }

        try {
            final Optional<Scan> possibleScan = this.repository.read(command.id());
            final Scan scan = possibleScan.orElseThrow(() -> new EntityNotFoundById(command.id()));
            final File projectDir =
                    Optional.ofNullable(this.projectDirectory)
                            .orElseThrow(GitCloneResultNotAvailable::new);

            // Register the indexers provided by the standalone library.
            final Map<Language, IndexingService> indexers = new EnumMap<>(Language.class);
            indexers.put(Language.JAVA, new JavaIndexService(this.progressDispatcher, projectDir));
            indexers.put(
                    Language.PYTHON, new PythonIndexService(this.progressDispatcher, projectDir));
            indexers.put(
                    Language.CSHARP, new CSharpIndexService(this.progressDispatcher, projectDir));

            // Index the modules each scanner will receive.
            for (Map.Entry<Language, IndexingService> entry : indexers.entrySet()) {
                final List<ProjectModule> languageIndex =
                        entry.getValue().index(scan.getPackageFolder().orElse(null));
                this.index.put(entry.getKey(), languageIndex);
            }

            // continue with scan
            this.commandBus.send(new ScanCommand(command.id()));
        } catch (Exception e) {
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.ERROR, e.getMessage()));
            this.compensate(command.id());
            throw e;
        }
    }

    private void handleScanCommand(@Nonnull ScanCommand command)
            throws EntityNotFoundById,
                    NoProjectDirectoryProvided,
                    NoIndexForProject,
                    NoCommitProvided,
                    ScanResultForLanguageAlreadyExists,
                    ClientDisconnected,
                    CBOMSerializationFailed,
                    NoGitUrlSpecifiedForScan {
        if (this.scanId != command.id()) {
            return;
        }

        try {
            final Optional<Scan> possibleScan = this.repository.read(command.id());
            final Scan scan = possibleScan.orElseThrow(() -> new EntityNotFoundById(command.id()));
            final GitUrl gitUrl =
                    scan.getGitUrl().orElseThrow(() -> new NoGitUrlSpecifiedForScan(scanId));
            final Commit commit = scan.getCommit().orElseThrow(NoCommitProvided::new);
            Optional.of(this.index).filter(m -> !m.isEmpty()).orElseThrow(NoIndexForProject::new);
            Optional.ofNullable(this.projectDirectory).orElseThrow(NoProjectDirectoryProvided::new);

            // progress scan statistics
            final long startTime = System.currentTimeMillis();
            int numberOfScannedLine = 0;
            int numberOfScannedFiles = 0;

            // Scan only languages selected during indexing.
            for (Map.Entry<Language, List<ProjectModule>> entry : this.index.entrySet()) {
                final Language language = entry.getKey();
                final ScannerService scanner;
                switch (language) {
                    case Language.JAVA -> {
                        final JavaScannerService javaScannerService =
                                new JavaScannerService(
                                        this.progressDispatcher, this.projectDirectory);
                        javaScannerService.setRequireBuild(false);
                        javaScannerService.addJavaDependencyJar(this.javaJarsDirPath);
                        scanner = javaScannerService;
                    }
                    case Language.PYTHON ->
                            scanner =
                                    new PythonScannerService(
                                            this.progressDispatcher, this.projectDirectory);
                    case Language.CSHARP ->
                            scanner =
                                    new CSharpScannerService(
                                            this.progressDispatcher, this.projectDirectory);
                    default -> {
                        continue;
                    }
                }

                final ScanResultDTO scanResultDTO = scanner.scan(entry.getValue());

                // update statistics
                numberOfScannedLine += scanResultDTO.numberOfScannedLines();
                numberOfScannedFiles += scanResultDTO.numberOfScannedFiles();

                if (scanResultDTO.cbom() != null) {
                    // add metadata
                    scanResultDTO
                            .cbom()
                            .addMetadata(
                                    gitUrl.value(),
                                    scan.getRevision().value(),
                                    commit.hash(),
                                    scan.getPackageFolder().map(Path::toString).orElse(null));
                    // update statistics
                    scan.reportScanResults(
                            new LanguageScan(
                                    language,
                                    new ScanMetadata(
                                            scanResultDTO.startTime(),
                                            scanResultDTO.endTime(),
                                            scanResultDTO.numberOfScannedLines(),
                                            scanResultDTO.numberOfScannedFiles()),
                                    scanResultDTO.cbom()));
                }
            }

            // publish scan finished and save state
            scan.scanFinished();
            this.repository.save(scan);

            this.progressDispatcher.send(
                    new ProgressMessage(
                            ProgressMessageType.SCANNED_DURATION,
                            String.valueOf((System.currentTimeMillis() - startTime) / 1000)));
            this.progressDispatcher.send(
                    new ProgressMessage(
                            ProgressMessageType.SCANNED_FILE_COUNT,
                            String.valueOf(numberOfScannedFiles)));
            this.progressDispatcher.send(
                    new ProgressMessage(
                            ProgressMessageType.SCANNED_NUMBER_OF_LINES,
                            String.valueOf(numberOfScannedLine)));
            this.progressDispatcher.send(
                    new ProgressMessage(
                            ProgressMessageType.CBOM,
                            Optional.ofNullable(scan.getConsolidatedCBOM())
                                    .orElseThrow(CBOMSerializationFailed::new)
                                    .toJSON()
                                    .toString()));
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.LABEL, "Finished"));
        } catch (Exception | NoSuchMethodError e) { // catch NoSuchMethodError: see issue #138
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.ERROR, e.getMessage()));
            throw e;
        } finally {
            this.compensate(command.id());
        }
    }

    @Override
    public void compensate(@Nonnull ScanId id) {
        // unregister process manager
        this.commandBus.unregister(
                this,
                List.of(
                        ResolvePurlCommand.class,
                        CloneGitRepositoryCommand.class,
                        IdentifyPackageFolderCommand.class,
                        IndexModulesCommand.class,
                        ScanCommand.class));
        // remove cloned repo
        Optional.ofNullable(this.projectDirectory)
                .ifPresent(
                        dir -> {
                            try {
                                FileUtils.deleteDirectory(dir);
                            } catch (Exception ignored) {
                                // ignore
                            }
                        });
    }
}
