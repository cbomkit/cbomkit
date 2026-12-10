package org.cbomkit.cli;

import jakarta.annotation.Nonnull;

import org.cbomkit.cli.command.ScanCommand;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ScopeType;

import java.util.ServiceConfigurationError;

@Command(name = "cbomkit", description = "Create a CycloneDX 1.6 cryptography bill of materials.")
public final class Main {
    @Option(
            names = {"-h", "--help"},
            usageHelp = true,
            scope = ScopeType.INHERIT,
            description = "Show help for this command.")
    private boolean help;

    public static void main(@Nonnull String[] args) {
        // Discover the available scanners before picocli parses commands or renders help.
        CommandLine cli = new CommandLine(new Main());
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
