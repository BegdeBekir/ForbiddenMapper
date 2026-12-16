package io.github.begdebekir.burp.common;

import burp.api.montoya.MontoyaApi;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/** Background thread pools that are shut down when the extension unloads. */
public final class Workers {
    private Workers() {}

    public static ExecutorService pool(MontoyaApi api, String name, int threads) {
        Net.logTo(api);
        AtomicInteger n = new AtomicInteger();
        ExecutorService ex = Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, name + "-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
        api.extension().registerUnloadingHandler(ex::shutdownNow);
        return ex;
    }

    /** Run once in the background, logging (not swallowing) failures. */
    public static void run(MontoyaApi api, ExecutorService ex, Runnable r) {
        ex.submit(() -> {
            try {
                r.run();
            } catch (Throwable t) {
                api.logging().logToError("Background task failed: " + t, t);
            }
        });
    }

    public static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
