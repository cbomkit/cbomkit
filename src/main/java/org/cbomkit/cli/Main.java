package org.cbomkit.cli;

import jakarta.annotation.Nonnull;

import org.cbomkit.cli.command.ScanCommand;

import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.ScopeType;

import java.util.ServiceConfigurationError;

public final class Main {
    private Main() {}

    public static void main(@Nonnull String[] args) {
        CommandSpec root = CommandSpec.create().name("cbomkit");
        root.usageMessage().description("Create a CycloneDX 1.6 cryptography bill of materials.");
        root.addOption(
                OptionSpec.builder("-h", "--help")
                        .usageHelp(true)
                        .scopeType(ScopeType.INHERIT)
                        .description("Show help for this command.")
                        .build());

        // Discover the available scanners before picocli parses commands or renders help.
        CommandLine cli = new CommandLine(root);
        try {
            ScanCommand.register(cli);
        } catch (ServiceConfigurationError | CommandLine.InitializationException error) {
            cli.getErr().println("cbomkit: " + error.getMessage());
            System.exit(CommandLine.ExitCode.SOFTWARE);
            return;
        }

        // Keep scan failures concise. Picocli handles invalid arguments and usage help.
        cli.setExecutionExceptionHandler(
                (error, command, parsed) -> {
                    command.getErr().println("cbomkit: " + error.getMessage());
                    return CommandLine.ExitCode.SOFTWARE;
                });

        System.exit(cli.execute(args));
    }
}
