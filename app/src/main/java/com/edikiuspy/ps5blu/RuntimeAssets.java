package com.edikiuspy.ps5blu;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Properties;

final class RuntimeAssets {
    final File base;
    final File runtime;
    final File app;
    final File work;
    final File tmp;
    final File pidFile;
    final File metaFile;
    final File pythonBin;
    final File runtimeLib;

    private RuntimeAssets(File base) {
        this.base = base;
        this.runtime = new File(base, "runtime");
        this.app = new File(base, "app");
        this.work = new File(base, "work");
        this.tmp = new File(work, "tmp");
        this.pidFile = new File(work, "run.pid");
        this.metaFile = new File(base, "exploit.properties");
        this.pythonBin = new File(runtime, "usr/bin/python3.14");
        this.runtimeLib = new File(runtime, "usr/lib");
    }

    static RuntimeAssets get(Context ctx) {
        return new RuntimeAssets(new File(ctx.getFilesDir(), "ps5blu"));
    }

    boolean runtimeReady() {
        return pythonBin.isFile();
    }

    boolean appReady() {
        return new File(app, "blu_autoload.py").isFile()
                && new File(app, "ps5-blu-point/exploit.py").isFile();
    }

    String pythonHome() {
        return new File(runtime, "usr").getAbsolutePath();
    }

    String pythonLib() {
        return new File(runtime, "usr/lib").getAbsolutePath();
    }

    void prepareBase() {
        base.mkdirs();
        work.mkdirs();
        tmp.mkdirs();
    }

    void ensureRuntime(Context ctx) throws IOException {
        prepareBase();
        if (runtimeReady()) return;
        File tmpRuntime = new File(base, "runtime.tmp");
        TarGzExtractor.deleteTree(tmpRuntime);
        tmpRuntime.mkdirs();
        try (InputStream in = ctx.getAssets().open("runtime.bin")) {
            TarGzExtractor.extract(in, tmpRuntime, 0);
        }
        makeExecutableTree(tmpRuntime);
        TarGzExtractor.deleteTree(runtime);
        if (!tmpRuntime.renameTo(runtime)) {
            throw new IOException("Could not move runtime into place");
        }
    }

    void ensureBundledApp(Context ctx) throws IOException {
        prepareBase();
        if (appReady()) return;
        extractSeed(ctx);
    }

    void extractSeed(Context ctx) throws IOException {
        prepareBase();
        File tmpApp = new File(base, "app.seed.tmp");
        TarGzExtractor.deleteTree(tmpApp);
        tmpApp.mkdirs();
        try (InputStream in = ctx.getAssets().open("seed.bin")) {
            TarGzExtractor.extract(in, tmpApp, 0);
        }
        makeReadableTree(tmpApp);
        TarGzExtractor.deleteTree(app);
        if (!tmpApp.renameTo(app)) {
            throw new IOException("Could not move bundled exploit into place");
        }
        Properties p = new Properties();
        p.setProperty("source", "Bundled seed (upstream main 37be0d7e)");
        p.setProperty("repo", "bundled");
        p.setProperty("ref", "37be0d7e99408bc5031e41d605b0dd3111d5fcf5");
        p.setProperty("updated", "2026-12-27");
        saveMeta(p);
    }

    Properties loadMeta() {
        Properties p = new Properties();
        if (metaFile.isFile()) {
            try (InputStream in = Files.newInputStream(metaFile.toPath())) {
                p.load(in);
            } catch (IOException ignored) {}
        }
        return p;
    }

    void saveMeta(Properties p) throws IOException {
        base.mkdirs();
        try (OutputStream out = new FileOutputStream(metaFile)) {
            p.store(out, "PS5 Blu Autoloader exploit source");
        }
    }

    static void makeExecutableTree(File root) throws IOException {
        Path start = root.toPath();
        Files.walkFileTree(start, new java.nio.file.SimpleFileVisitor<Path>() {
            @Override
            public java.nio.file.FileVisitResult visitFile(Path file, java.nio.file.attribute.BasicFileAttributes attrs) {
                if (Files.isSymbolicLink(file)) return java.nio.file.FileVisitResult.CONTINUE;
                File f = file.toFile();
                f.setReadable(true, false);
                f.setWritable(true, true);
                f.setExecutable(true, false);
                return java.nio.file.FileVisitResult.CONTINUE;
            }

            @Override
            public java.nio.file.FileVisitResult preVisitDirectory(Path dir, java.nio.file.attribute.BasicFileAttributes attrs) {
                if (Files.isSymbolicLink(dir)) return java.nio.file.FileVisitResult.CONTINUE;
                File f = dir.toFile();
                f.setReadable(true, false);
                f.setWritable(true, true);
                f.setExecutable(true, false);
                return java.nio.file.FileVisitResult.CONTINUE;
            }
        });
    }

    static void makeReadableTree(File root) throws IOException {
        Path start = root.toPath();
        Files.walkFileTree(start, new java.nio.file.SimpleFileVisitor<Path>() {
            @Override
            public java.nio.file.FileVisitResult visitFile(Path file, java.nio.file.attribute.BasicFileAttributes attrs) {
                if (Files.isSymbolicLink(file)) return java.nio.file.FileVisitResult.CONTINUE;
                file.toFile().setReadable(true, false);
                return java.nio.file.FileVisitResult.CONTINUE;
            }

            @Override
            public java.nio.file.FileVisitResult preVisitDirectory(Path dir, java.nio.file.attribute.BasicFileAttributes attrs) {
                if (Files.isSymbolicLink(dir)) return java.nio.file.FileVisitResult.CONTINUE;
                File f = dir.toFile();
                f.setReadable(true, false);
                f.setWritable(true, true);
                f.setExecutable(true, false);
                return java.nio.file.FileVisitResult.CONTINUE;
            }
        });
    }

}
