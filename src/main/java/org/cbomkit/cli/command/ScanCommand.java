package org.cbomkit.cli.command;

import jakarta.annotation.Nonnull;

import org.cbomkit.cli.output.CbomWriter;
import org.cbomkit.cli.scan.ScanRequest;
import org.cbomkit.cli.scan.ScannerPlugin;

import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.Model.PositionalParamSpec;

import java.nio.file.Path;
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
                        .description("Write the CycloneDX 1.6 JSON CBOM to FILE.")
                        .build();

        // Publish only after the selected scanner has returned a complete report.
        Callable<Integer> run =
                () -> {
                    ScanRequest request = new ScanRequest(target.getValue(), output.getValue());
                    CbomWriter.write(plugin.scan(request), request.output());
                    System.err.println("Wrote CBOM to " + request.output());
                    return CommandLine.ExitCode.OK;
                };
        CommandSpec command = CommandSpec.wrapWithoutInspection(run);
        command.addPositional(target).addOption(output);
        command.usageMessage().description(plugin.description());
        return command;
    }
}
