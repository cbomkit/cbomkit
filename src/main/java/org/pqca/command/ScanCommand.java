package org.pqca.command;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.cyclonedx.Version;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.files.IgnorePatterns;
import org.pqca.output.CbomWriter;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;
import picocli.CommandLine.TypeConversionException;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.Callable;

@Command(name = "scan", description = "Scan one target and write a new CBOM.")
public final class ScanCommand {
    private ScanCommand() {}

    @Nonnull
    public static CommandLine create() {
        var scan = new CommandLine(new ScanCommand());
        for (ScannerPlugin plugin : ServiceLoader.load(ScannerPlugin.class)) {
            scan.addSubcommand(plugin.commandName(), new ScanTarget(plugin).commandLine());
        }
        return scan.registerConverter(Version.class, ScanCommand::specVersion)
                .registerConverter(Phase.class, ScanCommand::phase)
                .setDefaultValueProvider(
                        arg -> arg.type() == Version.class
                                ? ScanRequest.DEFAULT_SPEC_VERSION.getVersionString()
                                : null);
    }

    @Command
    private static final class ScanTarget implements Callable<Integer> {
        @Nonnull private final ScannerPlugin plugin;
        @Nonnull private final LifecycleOption lifecycle = new LifecycleOption();

        @Spec private CommandSpec spec;

        @Parameters(index = "0")
        private String target;

        @Option(
                names = {"-o", "--output"},
                required = true,
                paramLabel = "FILE",
                description = "Write the CycloneDX JSON CBOM to FILE.")
        private Path output;

        @Option(
                names = "--spec-version",
                paramLabel = "VERSION",
                description = "CycloneDX version: 1.6 or 1.7 (default: ${DEFAULT-VALUE}).")
        private Version specVersion;

        @Option(
                names = "--ignore",
                paramLabel = "PATTERN",
                description =
                        "Leave out the files and directories that match PATTERN. "
                                + "Repeat to add patterns.")
        private List<String> ignore = new ArrayList<>();

        ScanTarget(@Nonnull ScannerPlugin plugin) {
            this.plugin = plugin;
        }

        @Nonnull
        CommandLine commandLine() {
            var command = new CommandLine(this);
            // Only the provider knows the target label and description at discovery time.
            spec.usageMessage().description(plugin.description());
            var parameter = spec.positionalParameters().getFirst();
            spec.remove(parameter)
                    .addPositional(parameter.toBuilder().paramLabel(plugin.targetLabel()).build());
            if (plugin.acceptsPhase()) {
                command.addMixin("lifecycle", lifecycle);
            }
            return command;
        }

        @Override
        public Integer call() throws Exception {
            try {
                ScanRequest request =
                        new ScanRequest(
                                target, output, IgnorePatterns.of(ignore), specVersion, lifecycle.phase);
                CbomWriter.write(plugin.scan(request), request.output(), specVersion);
                spec.commandLine().getErr().println("Wrote CBOM to " + request.output());
                return CommandLine.ExitCode.OK;
            } catch (IgnorePatterns.InvalidPatternException invalid) {
                throw new ParameterException(spec.commandLine(), invalid.getMessage());
            }
        }
    }

    private static final class LifecycleOption {
        @Option(
                names = "--phase",
                paramLabel = "PHASE",
                description =
                        "Set the CycloneDX lifecycle phase: design, pre-build, build, "
                                + "post-build, operations, discovery or decommission. "
                                + "Omitted by default.")
        @Nullable private Phase phase;
    }

    @Nonnull
    private static Phase phase(@Nonnull String value) {
        try {
            return Phase.fromString(value);
        } catch (IllegalArgumentException invalid) {
            throw new TypeConversionException("Unknown CycloneDX lifecycle phase '" + value + "'");
        }
    }

    @Nonnull
    private static Version specVersion(@Nonnull String value) {
        return switch (value) {
            case "1.6" -> Version.VERSION_16;
            case "1.7" -> Version.VERSION_17;
            default -> throw new TypeConversionException("Expected CycloneDX version 1.6 or 1.7");
        };
    }
}
