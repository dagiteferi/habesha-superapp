package et.superapp.identity.application.port.out;

public interface RateLimiterPort {
    /** Returns true if allowed within the window, false if rate limit exceeded. */
    boolean tryAcquire(String bucketKey, int maxRequests, long windowSeconds);
}
