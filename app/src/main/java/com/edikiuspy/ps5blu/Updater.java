package com.edikiuspy.ps5blu;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.Properties;

final class Updater {
    interface Listener {
        void log(String line);
    }

    private Updater() {}

    static Properties update(Context ctx, RuntimeAssets ra, String repo, String ref, Listener listener)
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
        ra.saveMeta(meta);
        listener.log("[update] Installed upstream " + repo + "@" + ref);
        return meta;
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
}
