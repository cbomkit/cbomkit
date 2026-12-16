package org.pqca.scan.code;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.cyclonedx.model.Bom;
import org.eclipse.jgit.lib.Constants;
import org.eclipse.jgit.lib.ObjectId;
import org.eclipse.jgit.lib.Ref;
import org.eclipse.jgit.lib.RefDatabase;
import org.eclipse.jgit.lib.Repository;
import org.eclipse.jgit.storage.file.FileRepositoryBuilder;
import org.pqca.scanning.CBOM;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Source identity for the entire checkout, read without fetching any refs or objects. */
record GitMetadata(@Nullable URI url, @Nullable String revision, @Nullable String commit) {
    @Nonnull private static final GitMetadata NONE = new GitMetadata(null, null, null);
    @Nonnull
    private static final Pattern SCP =
            Pattern.compile("^(?:[^/@:\\s]+@)?([\\w.-]+):([^/@:\\s]+/[^@\\s]+)$");

    void addTo(@Nonnull Bom bom) {
        new CBOM(bom).addMetadata(url == null ? null : url.toASCIIString(), revision, commit, null);
    }

    @Nonnull
    static GitMetadata discover(@Nonnull Path root, @Nonnull Map<String, String> env) {
        // Start at the target, irrespective of the caller's working directory or GIT_DIR.
        var builder = new FileRepositoryBuilder().setMustExist(true).findGitDir(root.toFile());
        if (builder.getGitDir() == null) {
            // actions/checkout can download an archive instead of creating a Git work tree.
            String workspace = env.get("GITHUB_WORKSPACE");
            try {
                if (workspace != null && !workspace.isBlank() && Files.isSameFile(root, Path.of(workspace))) {
                    return github(env);
                }
            } catch (IOException | IllegalArgumentException ignored) {
                // A workspace outside the runner may not be accessible here.
            }
            return NONE;
        }

        try (Repository repo = builder.build()) {
            Ref head = repo.exactRef(Constants.HEAD);
            if (repo.isBare() || head == null) {
                return NONE;
            }
            String origin = repo.getConfig().getString("remote", "origin", "url");
            URI url = repositoryUrl(origin);
            ObjectId id = head.getObjectId();
            String commit = id == null ? null : id.name();
            String revision =
                    head.isSymbolic() ? Repository.shortenRefName(head.getTarget().getName()) : null;

            // The workflow may be scanning a different checkout, even a fork at the same commit.
            GitMetadata action = github(env);
            if (action.commit != null
                    && action.commit.equalsIgnoreCase(commit)
                    && (origin == null || sameRepository(url, action.url))) {
                url = action.url;
                if (revision == null) {
                    revision = action.revision;
                }
            }
            if (revision == null && id != null) {
                revision = exactTag(repo.getRefDatabase(), id);
            }
            return new GitMetadata(url, revision, commit);
        } catch (IOException | IllegalArgumentException ignored) {
            // An unreadable checkout must not prevent analysis. Git errors can contain credentials.
            return NONE;
        }
    }

    @Nonnull
    private static GitMetadata github(@Nonnull Map<String, String> env) {
        String server = env.get("GITHUB_SERVER_URL");
        String repository = env.get("GITHUB_REPOSITORY");
        String sha = env.get("GITHUB_SHA");
        if (server == null
                || server.isBlank()
                || repository == null
                || !repository.matches("[\\w.-]+/[\\w.-]+")
                || sha == null
                || !ObjectId.isId(sha)) {
            return NONE;
        }
        URI url = repositoryUrl(server.replaceFirst("/+$", "") + "/" + repository);
        String ref = env.get("GITHUB_REF_NAME");
        return url == null ? NONE : new GitMetadata(url, ref == null || ref.isBlank() ? null : ref, sha);
    }

    private static boolean sameRepository(@Nullable URI origin, @Nullable URI github) {
        // The same repository may be cloned over SSH or with a .git suffix.
        return origin != null
                && github != null
                && origin.getRawAuthority().equalsIgnoreCase(github.getRawAuthority())
                && origin.getRawPath().replaceFirst("\\.git$", "").equalsIgnoreCase(github.getRawPath());
    }

    @Nullable
    private static String exactTag(@Nonnull RefDatabase refs, @Nonnull ObjectId id) {
        String match = null;
        try {
            for (Ref tag : refs.getRefsByPrefix(Constants.R_TAGS)) {
                if (id.equals(tag.getObjectId()) || id.equals(refs.peel(tag).getPeeledObjectId())) {
                    if (match != null) {
                        return null; // HEAD doesn't say which tag was checked out.
                    }
                    match = Repository.shortenRefName(tag.getName());
                }
            }
        } catch (IOException ignored) {
            return null; // A missing tag object doesn't invalidate HEAD.
        }
        return match;
    }

    @Nullable
    private static URI repositoryUrl(@Nullable String remote) {
        if (remote == null) {
            return null;
        }
        try {
            URI uri = new URI(SCP.matcher(remote).replaceFirst("ssh://$1/$2"));
            if (!uri.isAbsolute()
                    || uri.getHost() == null
                    || !Set.of("https", "http", "ssh", "git").contains(uri.getScheme())) {
                return null;
            }
            // Rebuild from public parts only. User info, query and fragment can all carry tokens.
            String host = uri.getHost().toLowerCase(Locale.ROOT);
            String path = uri.getRawPath().replaceFirst("/+$", "");
            if (path.isEmpty()) {
                return null;
            }
            // CBOMkit's viewer appends /blob/... or /src/... to these sites' web URLs.
            if (uri.getPort() == -1
                    && Set.of("github.com", "gitlab.com", "bitbucket.org").contains(host)) {
                return new URI("https://" + host + path.replaceFirst("\\.git$", ""));
            }
            String port = uri.getPort() == -1 ? "" : ":" + uri.getPort();
            return new URI(uri.getScheme() + "://" + host + port + path);
        } catch (URISyntaxException ignored) {
            return null;
        }
    }
}
