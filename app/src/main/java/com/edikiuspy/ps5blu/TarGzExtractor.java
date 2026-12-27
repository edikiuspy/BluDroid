package com.edikiuspy.ps5blu;

import java.io.BufferedInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.GZIPInputStream;

/** Minimal streaming tar.gz extractor supporting ustar, GNU long names and PAX headers. */
final class TarGzExtractor {
    private TarGzExtractor() {}

    static void extract(InputStream raw, File destDir, int stripComponents) throws IOException {
        destDir.mkdirs();
        Path dest = destDir.toPath().toAbsolutePath().normalize();
        try (InputStream in = new BufferedInputStream(new GZIPInputStream(raw, 65536), 65536)) {
            byte[] hdr = new byte[512];
            String longName = null;
            String longLink = null;
            String paxPath = null;
            String paxLink = null;
            Long paxSize = null;

            while (true) {
                if (!readBlock(in, hdr)) break;
                if (isZeroBlock(hdr)) break;

                String name = cstr(hdr, 0, 100);
                long mode = parseNumber(hdr, 100, 8);
                long size = parseNumber(hdr, 124, 12);
                char type = (char) (hdr[156] & 0xff);
                if (type == 0) type = '0';
                String link = cstr(hdr, 157, 100);
                String magic = cstr(hdr, 257, 6);
                if (magic.startsWith("ustar")) {
                    String prefix = cstr(hdr, 345, 155);
                    if (!prefix.isEmpty()) name = prefix + "/" + name;
                }

                if (type == 'L' || type == 'K') {
                    byte[] data = readData(in, size);
                    String value = cstr(data, 0, data.length);
                    if (type == 'L') longName = value; else longLink = value;
                    continue;
                }
                if (type == 'x' || type == 'g') {
                    Map<String, String> pax = parsePax(readData(in, size));
                    if (type == 'x') {
                        if (pax.containsKey("path")) paxPath = pax.get("path");
                        if (pax.containsKey("linkpath")) paxLink = pax.get("linkpath");
                        if (pax.containsKey("size")) {
                            try { paxSize = Long.parseLong(pax.get("size")); } catch (NumberFormatException ignored) {}
                        }
                    }
                    continue;
                }
                if (type == 'V') {
                    skipFully(in, padded(size));
                    continue;
                }

                if (longName != null) name = longName;
                if (longLink != null) link = longLink;
                if (paxPath != null) name = paxPath;
                if (paxLink != null) link = paxLink;
                if (paxSize != null) size = paxSize;
                longName = longLink = paxPath = paxLink = null;
                paxSize = null;

                String rel = stripPath(name, stripComponents);
                if (rel == null || rel.isEmpty()) {
                    skipFully(in, padded(size));
                    continue;
                }
                Path target = dest.resolve(rel).normalize();
                if (!target.startsWith(dest)) {
                    throw new IOException("Tar entry escapes destination: " + name);
                }

                if (type == '5') {
                    Files.createDirectories(target);
                    skipFully(in, padded(size));
                } else if (type == '2') {
                    Files.createDirectories(target.getParent());
                    deleteIfExists(target);
                    Files.createSymbolicLink(target, Paths.get(link));
                    skipFully(in, padded(size));
                } else if (type == '1') {
                    Files.createDirectories(target.getParent());
                    deleteIfExists(target);
                    String lrel = stripPath(link, stripComponents);
                    Path linkTarget = dest.resolve(lrel == null ? link : lrel).normalize();
                    if (Files.exists(linkTarget, LinkOption.NOFOLLOW_LINKS)) {
                        try {
                            Files.createLink(target, linkTarget);
                        } catch (Exception e) {
                            Files.copy(linkTarget, target, StandardCopyOption.REPLACE_EXISTING);
                        }
                    } else {
                        Files.write(target, new byte[0]);
                    }
                    skipFully(in, padded(size));
                } else if (type == '0' || type == '7') {
                    Files.createDirectories(target.getParent());
                    if (Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) {
                        deleteTree(target.toFile());
                    }
                    try (OutputStream out = Files.newOutputStream(target,
                            StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                            StandardOpenOption.WRITE)) {
                        copyN(in, out, size);
                    }
                    skipFully(in, padded(size));
                } else {
                    skipFully(in, padded(size));
                }
            }
        }
    }

    private static boolean readBlock(InputStream in, byte[] hdr) throws IOException {
        int off = 0;
        while (off < hdr.length) {
            int n = in.read(hdr, off, hdr.length - off);
            if (n < 0) {
                if (off == 0) return false;
                throw new EOFException("Truncated tar header");
            }
            off += n;
        }
        return true;
    }

    private static boolean isZeroBlock(byte[] b) {
        for (byte v : b) if (v != 0) return false;
        return true;
    }

    private static String cstr(byte[] b, int off, int len) {
        int end = off;
        int max = Math.min(b.length, off + len);
        while (end < max && b[end] != 0) end++;
        return new String(b, off, end - off, StandardCharsets.UTF_8);
    }

    private static long parseNumber(byte[] b, int off, int len) {
        if ((b[off] & 0x80) != 0) {
            long v = 0;
            for (int i = 1; i < len; i++) v = (v << 8) | (b[off + i] & 0xff);
            return v;
        }
        int end = off;
        int max = off + len;
        while (end < max && (b[end] == ' ' || b[end] == 0)) end++;
        long v = 0;
        while (end < max && b[end] >= '0' && b[end] <= '7') {
            v = (v << 3) + (b[end] - '0');
            end++;
        }
        return v;
    }

    private static long padded(long size) {
        long rem = size % 512;
        return rem == 0 ? 0 : 512 - rem;
    }

    private static byte[] readData(InputStream in, long size) throws IOException {
        if (size < 0 || size > 8L * 1024 * 1024) throw new IOException("Unsupported tar metadata size " + size);
        byte[] data = new byte[(int) size];
        int off = 0;
        while (off < data.length) {
            int n = in.read(data, off, data.length - off);
            if (n < 0) throw new EOFException("Truncated tar metadata");
            off += n;
        }
        skipFully(in, padded(size));
        return data;
    }

    private static void copyN(InputStream in, OutputStream out, long size) throws IOException {
        byte[] buf = new byte[65536];
        long left = size;
        while (left > 0) {
            int want = (int) Math.min(buf.length, left);
            int n = in.read(buf, 0, want);
            if (n < 0) throw new EOFException("Truncated tar file");
            out.write(buf, 0, n);
            left -= n;
        }
    }

    private static void skipFully(InputStream in, long n) throws IOException {
        long left = n;
        byte[] buf = new byte[8192];
        while (left > 0) {
            int want = (int) Math.min(buf.length, left);
            int r = in.read(buf, 0, want);
            if (r < 0) throw new EOFException("Truncated tar padding");
            left -= r;
        }
    }

    private static Map<String, String> parsePax(byte[] data) {
        Map<String, String> out = new HashMap<>();
        int pos = 0;
        while (pos < data.length) {
            int sp = pos;
            while (sp < data.length && data[sp] != ' ') sp++;
            if (sp >= data.length) break;
            int len;
            try {
                len = Integer.parseInt(new String(data, pos, sp - pos, StandardCharsets.US_ASCII));
            } catch (NumberFormatException e) {
                break;
            }
            if (len <= 0 || pos + len > data.length) break;
            int recEnd = pos + len;
            int nl = recEnd - 1;
            if (nl >= 0 && data[nl] == '\n') {
                int eq = sp + 1;
                while (eq < nl && data[eq] != '=') eq++;
                if (eq < nl) {
                    String key = new String(data, sp + 1, eq - (sp + 1), StandardCharsets.UTF_8);
                    String val = new String(data, eq + 1, nl - (eq + 1), StandardCharsets.UTF_8);
                    out.put(key, val);
                }
            }
            pos = recEnd;
        }
        return out;
    }

    static String stripPath(String name, int strip) {
        String[] parts = name.replace('\\', '/').split("/");
        StringBuilder sb = new StringBuilder();
        int skipped = 0;
        for (String p : parts) {
            if (p.isEmpty() || p.equals(".")) continue;
            if (skipped < strip) {
                skipped++;
                continue;
            }
            if (sb.length() > 0) sb.append('/');
            sb.append(p);
        }
        return sb.toString();
    }

    static void deleteIfExists(Path path) throws IOException {
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            deleteTree(path.toFile());
        } else {
            Files.deleteIfExists(path);
        }
    }

    static void deleteTree(File f) throws IOException {
        if (f == null || !f.exists() && !Files.isSymbolicLink(f.toPath())) return;
        Path root = f.toPath();
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            Files.deleteIfExists(root);
            return;
        }
        Files.walkFileTree(root, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.deleteIfExists(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path dir, IOException exc) throws IOException {
                Files.deleteIfExists(dir);
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
