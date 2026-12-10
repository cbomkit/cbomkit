package org.cbomkit.cli;

import jakarta.annotation.Nonnull;

import org.cbomkit.cli.command.ScanCommand;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ScopeType;

@Command(
        name = "cbomkit",
        description = "Create a CycloneDX 1.6 cryptography bill of materials.",
        subcommands = ScanCommand.class)
public final class Main {
    @Option(
            names = {"-h", "--help"},
            usageHelp = true,
            scope = ScopeType.INHERIT,
            description = "Show help for this command.")
    private boolean help;

    public static void main(@Nonnull String[] args) {
        // Keep operational errors concise. Picocli handles invalid arguments and usage help.
        CommandLine cli = new CommandLine(new Main());
        cli.setExecutionExceptionHandler(
                (error, command, parsed) -> {
                    command.getErr().println("cbomkit: " + error.getMessage());
                    return CommandLine.ExitCode.SOFTWARE;
                });

        System.exit(cli.execute(args));
    }
}
