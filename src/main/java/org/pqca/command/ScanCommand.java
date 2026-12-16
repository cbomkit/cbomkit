package org.pqca.command;

import jakarta.annotation.Nonnull;

import org.cyclonedx.Version;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.files.IgnorePatterns;
import org.pqca.output.CbomWriter;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;

import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.Model.PositionalParamSpec;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.TypeConversionException;

import java.nio.file.Path;
import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.Callable;

public final class ScanCommand {
    private ScanCommand() {}

    public static void register(@Nonnull CommandLine root) {
        // Attach the group first so its children inherit the root help option.
        CommandSpec scan = CommandSpec.create().name("scan");
        scan.usageMessage().description("Scan one target and write a new CBOM.");
        root.addSubcommand(scan);

        // Each classpath provider contributes its own command name and help.
        for (ScannerPlugin plugin : ServiceLoader.load(ScannerPlugin.class)) {
            scan.addSubcommand(plugin.commandName(), commandFor(plugin));
        }
    }

    @Nonnull
    private static CommandSpec commandFor(@Nonnull ScannerPlugin plugin) {
        // Every scanner accepts one target and one report destination.
        PositionalParamSpec target =
                PositionalParamSpec.builder()
                        .index("0")
                        .arity("1")
                        .required(true)
                        .type(String.class)
                        .paramLabel(plugin.targetLabel())
                        .build();
        OptionSpec output =
                OptionSpec.builder("-o", "--output")
                        .required(true)
                        .type(Path.class)
                        .paramLabel("FILE")
                        .description("Write the CycloneDX JSON CBOM to FILE.")
                        .build();
        OptionSpec specVersion =
                OptionSpec.builder("--spec-version")
                        .type(Version.class)
                        .converters(ScanCommand::specVersion)
                        .paramLabel("VERSION")
                        .defaultValue(ScanRequest.DEFAULT_SPEC_VERSION.getVersionString())
                        .description("CycloneDX version: 1.6 or 1.7 (default: ${DEFAULT-VALUE}).")
                        .build();
        OptionSpec phase =
                OptionSpec.builder("--phase")
                        .type(Phase.class)
                        .converters(ScanCommand::phase)
                        .paramLabel("PHASE")
                        .description(
                                "Set the CycloneDX lifecycle phase: design, pre-build, build, "
                                        + "post-build, operations, discovery or decommission. "
                                        + "Omitted by default.")
                        .build();
        OptionSpec ignore =
                OptionSpec.builder("--ignore")
                        .arity("1")
                        .type(List.class)
                        .auxiliaryTypes(String.class)
                        .paramLabel("PATTERN")
                        .description(
                                "Leave out the files and directories that match PATTERN. "
                                        + "Repeat to add patterns.")
                        .build();

        // Publish only after the selected scanner has returned a complete report. A malformed
        // pattern, given with --ignore or in an ignore file, is a usage error.
        Callable<Integer> run =
                () -> {
                    try {
                        ScanRequest request =
                                new ScanRequest(
                                        target.getValue(),
                                        output.getValue(),
                                        IgnorePatterns.of(valuesOf(ignore)),
                                        specVersion.getValue(),
                                        phase.getValue());
                        CbomWriter.write(plugin.scan(request), request.output(), request.specVersion());
                        System.err.println("Wrote CBOM to " + request.output());
                        return CommandLine.ExitCode.OK;
                    } catch (IgnorePatterns.InvalidPatternException invalid) {
                        throw new ParameterException(
                                ignore.command().commandLine(), invalid.getMessage());
                    }
                };
        CommandSpec command = CommandSpec.wrapWithoutInspection(run);
        command.addPositional(target).addOption(output).addOption(specVersion).addOption(ignore);
        if (plugin.acceptsPhase()) {
            command.addOption(phase);
        }
        command.usageMessage().description(plugin.description());
        return command;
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

    @Nonnull
    private static List<String> valuesOf(@Nonnull OptionSpec option) {
        List<String> values = option.getValue();
        return values == null ? List.of() : values;
    }
}
