package com.edikiuspy.ps5blu;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

final class Updater {
    interface Listener {
        void log(String line);
    }

    private Updater() {}

    static final class UpdateResult {
        final Properties meta;
        final boolean compatApplied;

        UpdateResult(Properties meta, boolean compatApplied) {
            this.meta = meta;
            this.compatApplied = compatApplied;
        }
    }

    static UpdateResult update(Context ctx, RuntimeAssets ra, String repo, String ref, Listener listener)
            throws Exception {
        repo = repo == null ? "" : repo.trim();
        ref = ref == null ? "" : ref.trim();
        if (!repo.matches("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")) {
            throw new IllegalArgumentException("Update source must look like owner/repo");
        }
        if (ref.isEmpty() || ref.contains("..") || ref.contains(" ")) {
            throw new IllegalArgumentException("Ref must be a branch, tag or commit");
        }
        if (!ra.runtimeReady()) throw new IllegalStateException("Python runtime is not ready yet");

        ra.prepareBase();
        File tarFile = new File(ra.work, "exploit-update.tar.gz");
        File staging = new File(ra.work, "app.staging");
        TarGzExtractor.deleteTree(staging);
        staging.mkdirs();

        String tarUrl = resolveDownloadUrl(repo, ref);
        listener.log("[update] Downloading " + tarUrl);
        download(tarUrl, tarFile, listener);
        listener.log("[update] Download complete (" + tarFile.length() + " bytes), extracting...");

        try (InputStream in = new FileInputStream(tarFile)) {
            TarGzExtractor.extract(in, staging, 1);
        }
        RuntimeAssets.makeReadableTree(staging);

        if (!new File(staging, "blu_autoload.py").isFile()
                || !new File(staging, "ps5-blu-point/exploit.py").isFile()
                || !new File(staging, "ps5-blu-point/offsets.py").isFile()
                || !new File(staging, "ps5-blu-point/chains/relapse_offsets.py").isFile()) {
            throw new IOException("Downloaded archive does not look like ps5-blu-point-autoloader");
        }

        boolean compatApplied = false;
        Boolean upstreamHasAio = pythonCheck(ra, staging,
                "import sys; sys.path.insert(0, 'ps5-blu-point'); "
                        + "import offsets; "
                        + "print('YES' if 'aio_submit_read' in offsets.LK_WRAPPERS.get('6.50', {}) else 'NO')");
        if (upstreamHasAio == null) {
            // Python in app storage cannot be exec'd by some Android 10+ apps
            // (W^X SELinux); fall back to checking the PR #4 marker flags.
            String autoloadText = RuntimeAssets.readText(new File(staging, "blu_autoload.py"));
            upstreamHasAio = autoloadText.contains("--kaslr-settle-us")
                    && autoloadText.contains("--payload-delay");
            listener.log("[update] Python check unavailable; text detection says 4.00-6.50 fixes "
                    + (upstreamHasAio ? "present" : "missing"));
        }
        if (!upstreamHasAio) {
            listener.log("[update] Upstream still lacks the 4.00-6.50 fixes; applying built-in compatibility patch");
            RuntimeAssets.copyAssetTree(ctx.getAssets(), "compat", staging);
            compatApplied = true;
        } else {
            listener.log("[update] Upstream already contains the 4.00-6.50 fixes");
        }

        File offsetsFile = new File(staging, "ps5-blu-point/chains/relapse_offsets.py");
        String offsetsText = RuntimeAssets.readText(offsetsFile);
        if (offsetsText.contains("node_mutex=0x00CF7290")) {
            offsetsText = offsetsText.replace("node_mutex=0x00CF7290", "node_mutex=0x1A7F478");
            RuntimeAssets.writeText(offsetsFile, offsetsText);
            compatApplied = true;
            listener.log("[update] Applied 6.x node_mutex fix (0x00CF7290 -> 0x1A7F478)");
        }

        Boolean mutexOk = pythonCheck(ra, staging,
                "import sys; sys.path.insert(0, 'ps5-blu-point'); "
                        + "from chains.relapse_offsets import RELAPSE_OFFSETS; "
                        + "print(hex(RELAPSE_OFFSETS['6.50']['node_mutex']))");
        if (mutexOk == null) {
            listener.log("[update] Note: could not verify 6.50 offsets with Python");
        } else if (mutexOk) {
            listener.log("[update] Verified 6.50 node_mutex offset");
        } else {
            listener.log("[update] Warning: 6.50 node_mutex offset check returned unexpected value");
        }

        RuntimeAssets.makeReadableTree(staging);
        File old = new File(ra.base, "app.old");
        TarGzExtractor.deleteTree(old);
        if (ra.app.exists()) {
            if (!ra.app.renameTo(old)) throw new IOException("Could not move current exploit aside");
        }
        if (!staging.renameTo(ra.app)) {
            if (old.exists()) old.renameTo(ra.app);
            throw new IOException("Could not install updated exploit");
        }
        TarGzExtractor.deleteTree(old);
        try { tarFile.delete(); } catch (Exception ignored) {}

        Properties meta = new Properties();
        meta.setProperty("source", "GitHub update");
        meta.setProperty("repo", repo);
        meta.setProperty("ref", ref);
        meta.setProperty("updated", new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date()));
        meta.setProperty("compat", compatApplied ? "yes" : "no");
        ra.saveMeta(meta);
        listener.log("[update] Installed " + repo + " @ " + ref
                + (compatApplied ? " (with 6.50 compatibility fixes)" : ""));
        return new UpdateResult(meta, compatApplied);
    }

    static void restoreBundled(Context ctx, RuntimeAssets ra, Listener listener) throws Exception {
        listener.log("[update] Restoring bundled exploit...");
        ra.extractSeed(ctx);
        listener.log("[update] Bundled exploit restored");
    }

    private static String resolveDownloadUrl(String repo, String ref) {
        String safeRef = ref;
        if (safeRef.startsWith("refs/")) {
            return "https://codeload.github.com/" + repo + "/tar.gz/" + safeRef;
        }
        if (safeRef.matches("[0-9a-fA-F]{7,40}")) {
            return "https://codeload.github.com/" + repo + "/tar.gz/" + safeRef;
        }
        // Branches (including slash names) work as refs/heads/<name> on codeload.
        return "https://codeload.github.com/" + repo + "/tar.gz/refs/heads/" + safeRef;
    }

    private static void download(String urlStr, File outFile, Listener listener) throws IOException {
        IOException last = null;
        String[] candidates;
        if (urlStr.contains("/refs/heads/")) {
            String base = urlStr.substring(0, urlStr.indexOf("/refs/heads/"));
            String ref = urlStr.substring(urlStr.indexOf("/refs/heads/") + "/refs/heads/".length());
            candidates = new String[] {
                    urlStr,
                    base + "/refs/tags/" + ref,
                    base + "/" + ref
            };
        } else {
            candidates = new String[] { urlStr };
        }
        for (String candidate : candidates) {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(candidate);
                conn = (HttpURLConnection) url.openConnection();
                conn.setInstanceFollowRedirects(true);
                conn.setConnectTimeout(20000);
                conn.setReadTimeout(120000);
                conn.setRequestProperty("User-Agent", "Ps5BluAutoloader-Android");
                int code = conn.getResponseCode();
                if (code != 200) {
                    last = new IOException("HTTP " + code + " for " + candidate);
                    continue;
                }
                long total = conn.getContentLengthLong();
                long done = 0;
                long lastLog = 0;
                try (InputStream in = conn.getInputStream();
                     OutputStream out = new FileOutputStream(outFile)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                        done += n;
                        if (done - lastLog > 512 * 1024) {
                            lastLog = done;
                            if (total > 0) {
                                listener.log("[update] " + (done * 100 / total) + "% (" + done + " / " + total + ")");
                            } else {
                                listener.log("[update] " + done + " bytes");
                            }
                        }
                    }
                }
                return;
            } catch (IOException e) {
                last = e;
            } finally {
                if (conn != null) conn.disconnect();
            }
        }
        throw last != null ? last : new IOException("Download failed");
    }

    /** Runs a small Python snippet (via root if available, else as the app uid); null on failure. */
    private static Boolean pythonCheck(RuntimeAssets ra, File cwd, String code) {
        // Root avoids the Android 10+ W^X restriction on executing files from app storage.
        String cmd = "cd " + RootShell.quote(cwd.getAbsolutePath())
                + " && export LD_LIBRARY_PATH=" + RootShell.quote(ra.pythonLib())
                + " PYTHONHOME=" + RootShell.quote(ra.pythonHome())
                + " PYTHONDONTWRITEBYTECODE=1 PATH=/system/bin:/system/xbin:/product/bin"
                + " TMPDIR=" + RootShell.quote(ra.tmp.getAbsolutePath())
                + " && " + RootShell.quote(ra.pythonBin.getAbsolutePath())
                + " -c " + RootShell.quote(code) + " 2>&1";
        RootShell.Result rootResult = RootShell.run(cmd, 15000);
        if (!rootResult.timedOut && rootResult.exitCode == 0) {
            Boolean parsed = parsePythonCheck(code, rootResult.output);
            if (parsed != null) return parsed;
        }

        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(ra.pythonBin.getAbsolutePath(), "-c", code);
            pb.directory(cwd);
            pb.redirectErrorStream(true);
            pb.environment().put("LD_LIBRARY_PATH", ra.pythonLib());
            pb.environment().put("PYTHONHOME", ra.pythonHome());
            pb.environment().put("PYTHONDONTWRITEBYTECODE", "1");
            pb.environment().put("PATH", "/system/bin:/system/xbin");
            pb.environment().put("TMPDIR", ra.tmp.getAbsolutePath());
            p = pb.start();
            final Process started = p;
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            Thread t = new Thread(() -> {
                try (InputStream in = started.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
                } catch (IOException ignored) {}
            });
            t.setDaemon(true);
            t.start();
            boolean finished = p.waitFor(15, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                return null;
            }
            t.join(500);
            if (p.exitValue() != 0) return null;
            return parsePythonCheck(code, bos.toString(StandardCharsets.UTF_8.name()));
        } catch (Exception e) {
            return null;
        } finally {
            if (p != null) p.destroy();
        }
    }

    private static Boolean parsePythonCheck(String code, String output) {
        if (output == null) return null;
        for (String line : output.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.equals("YES")) return Boolean.TRUE;
            if (trimmed.equals("NO")) return Boolean.FALSE;
        }
        if (code.contains("hex(")) {
            String lower = output.toLowerCase(Locale.US);
            if (lower.contains("0x1a7f478")) return Boolean.TRUE;
            if (lower.contains("0x")) return Boolean.FALSE;
        }
        return null;
    }
}
