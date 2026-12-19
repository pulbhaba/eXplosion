package com.akbo.auth.api.cli;

import org.springframework.boot.Banner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.context.ConfigurableApplicationContext;

import java.io.Console;
import java.io.InputStream;
import java.io.PrintStream;

/** Runs the headless local-user commands without starting the web application. */
public final class AuthCliLauncher {

    private AuthCliLauncher() {
        // Utility class.
    }

    public static int run(final String[] args) {
        return run(args, System.in, System.out, System.err, systemConsoleReader());
    }

    static int run(
            final String[] args,
            final InputStream input,
            final PrintStream out,
            final PrintStream err,
            final LocalUserCli.ConsolePasswordReader consolePasswordReader) {
        final LocalUserCommand command;
        try {
            command = LocalUserCommandParser.parse(args);
        } catch (LocalUserCliException e) {
            err.println("Error: " + e.getMessage());
            err.println();
            err.print(LocalUserCommandParser.USAGE);
            return 2;
        }

        if (command.action() == LocalUserCommand.Action.HELP) {
            out.print(LocalUserCommandParser.USAGE);
            return 0;
        }

        try (ConfigurableApplicationContext context = startContext()) {
            final LocalUserCli cli =
                    new LocalUserCli(
                            context.getBean(LocalUserCommandService.class),
                            input,
                            consolePasswordReader,
                            out,
                            err);
            return cli.execute(command);
        } catch (RuntimeException e) {
            err.println(
                    "Error: the local user command could not start. Check the database "
                            + "configuration and try again.");
            return 1;
        }
    }

    private static ConfigurableApplicationContext startContext() {
        final SpringApplication application = new SpringApplication(AuthCliConfiguration.class);
        application.setWebApplicationType(WebApplicationType.NONE);
        application.setBannerMode(Banner.Mode.OFF);
        return application.run(
                "--spring.jpa.show-sql=false",
                "--spring.main.log-startup-info=false",
                "--logging.level.root=warn");
    }

    private static LocalUserCli.ConsolePasswordReader systemConsoleReader() {
        final Console console = System.console();
        return console == null ? null : console::readPassword;
    }
}
