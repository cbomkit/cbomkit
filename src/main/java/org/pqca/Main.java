package org.pqca;

import jakarta.annotation.Nonnull;

import org.pqca.command.ScanCommand;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ScopeType;

import java.util.ServiceConfigurationError;

@Command(name = "cbomkit", description = "Create a CycloneDX JSON cryptography bill of materials.")
public final class Main {
    @SuppressWarnings("unused") // Picocli handles usage help directly.
    @Option(
            names = {"-h", "--help"},
            usageHelp = true,
            scope = ScopeType.INHERIT,
            description = "Show help for this command.")
    private boolean help;

    private Main() {}

    public static void main(@Nonnull String[] args) {
        CommandLine cli = new CommandLine(new Main());
        try {
            cli.addSubcommand(ScanCommand.create());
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
