package com.akbo.auth.api.cli;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

class AuthCliLauncherTest {

    @Test
    void help_returnsSuccessWithoutOpeningDatabase() {
        ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
        ByteArrayOutputStream errBytes = new ByteArrayOutputStream();

        int exitCode =
                AuthCliLauncher.run(
                        new String[] {"local-user", "--help"},
                        InputStream.nullInputStream(),
                        printStream(outBytes),
                        printStream(errBytes),
                        null);

        assertThat(exitCode).isZero();
        assertThat(outBytes.toString(StandardCharsets.UTF_8)).contains("local-user add");
        assertThat(errBytes.toString(StandardCharsets.UTF_8)).isEmpty();
    }

    @Test
    void invalidArguments_returnUsageErrorWithoutOpeningDatabase() {
        ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
        ByteArrayOutputStream errBytes = new ByteArrayOutputStream();

        int exitCode =
                AuthCliLauncher.run(
                        new String[] {"local-user", "add", "--role", "owner"},
                        InputStream.nullInputStream(),
                        printStream(outBytes),
                        printStream(errBytes),
                        null);

        assertThat(exitCode).isEqualTo(2);
        assertThat(outBytes.toString(StandardCharsets.UTF_8)).isEmpty();
        assertThat(errBytes.toString(StandardCharsets.UTF_8)).contains("--username is required");
    }

    @Test
    void passwordArgument_isRejectedWithoutEchoingTheSecret() {
        ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
        ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
        String secret = "SecretPassword1!";

        int exitCode =
                AuthCliLauncher.run(
                        new String[] {
                            "local-user", "add", "--username", "admin", "--password=" + secret
                        },
                        InputStream.nullInputStream(),
                        printStream(outBytes),
                        printStream(errBytes),
                        null);

        assertThat(exitCode).isEqualTo(2);
        assertThat(errBytes.toString(StandardCharsets.UTF_8))
                .contains("not accepted as command-line arguments")
                .doesNotContain(secret);
    }

    private PrintStream printStream(final ByteArrayOutputStream bytes) {
        return new PrintStream(bytes, true, StandardCharsets.UTF_8);
    }
}
