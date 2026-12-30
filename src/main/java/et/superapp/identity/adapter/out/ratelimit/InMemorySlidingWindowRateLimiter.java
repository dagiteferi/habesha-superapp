package et.superapp.identity.adapter.out.ratelimit;

import et.superapp.identity.application.port.out.RateLimiterPort;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * Thread-safe in-memory sliding-window rate limiter (gateway enforces distributed Valkey limits).
 * Callers must pass keyed hashes instead of raw phone numbers or PII.
 */
@Component
public class InMemorySlidingWindowRateLimiter implements RateLimiterPort {

    private final Map<String, Deque<Instant>> buckets = new ConcurrentHashMap<>();

    @Override
    public boolean tryAcquire(String bucketKey, int maxRequests, long windowSeconds) {
        if (maxRequests <= 0) {
            return false;
        }
        Instant now = Instant.now();
        Instant cutoff = now.minusSeconds(windowSeconds);
        Deque<Instant> timestamps = buckets.computeIfAbsent(bucketKey, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && !timestamps.peekFirst().isAfter(cutoff)) {
                timestamps.removeFirst();
            }
            if (timestamps.size() >= maxRequests) {
                return false;
            }
            timestamps.addLast(now);
            return true;
        }
    }

    public void clear() {
        buckets.clear();
    }
}
