package com.edikiuspy.ps5blu;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

final class RootShell {
    private RootShell() {}

    static final class Result {
        final int exitCode;
        final String output;
        final boolean timedOut;

        Result(int exitCode, String output, boolean timedOut) {
            this.exitCode = exitCode;
            this.output = output;
            this.timedOut = timedOut;
        }
    }

    static Process start(String command) throws IOException {
        // Use the absolute path: KernelSU's sucompat kernel hook intercepts
        // execve("/system/bin/su") and redirects it to the root daemon.
        ProcessBuilder pb = new ProcessBuilder("/system/bin/su", "-c", command);
        pb.directory(new File("/"));
        pb.redirectErrorStream(true);
        return pb.start();
    }

    static Result run(String command, long timeoutMs) {
        Process p = null;
        try {
            p = start(command);
            final InputStream in = p.getInputStream();
            final ByteArrayOutputStream bos = new ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                byte[] buf = new byte[4096];
                try {
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        if (bos.size() < 256 * 1024) bos.write(buf, 0, n);
                    }
                } catch (IOException ignored) {}
            }, "root-run-reader");
            reader.setDaemon(true);
            reader.start();
            boolean finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!finished) {
                p.destroy();
                if (!p.waitFor(1500, TimeUnit.MILLISECONDS)) p.destroyForcibly();
                reader.join(500);
                return new Result(-1, bos.toString(StandardCharsets.UTF_8.name()), true);
            }
            reader.join(500);
            return new Result(p.exitValue(), bos.toString(StandardCharsets.UTF_8.name()), false);
        } catch (Exception e) {
            if (p != null) p.destroy();
            return new Result(-1, e.toString(), false);
        }
    }

    static String quote(String s) {
        if (s == null) return "''";
        return "'" + s.replace("'", "'\\''") + "'";
    }
}
