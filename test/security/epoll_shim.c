/* epoll_pwait2 LD_PRELOAD shim for valgrind memcheck runs.
 *
 * valgrind 3.19 (Debian bookworm) has no syscall wrapper for
 * epoll_pwait2() (added upstream in valgrind 3.20): the gtp-guard
 * scheduler gets ENOSYS and busy-loops, so no packet is ever processed
 * under memcheck. This shim reimplements epoll_pwait2() on top of
 * epoll_pwait() (wrapped by valgrind since forever) with the timespec
 * timeout rounded up to milliseconds — plenty for the test harness.
 *
 * Build: gcc -shared -fPIC -O2 -o epoll_shim.so epoll_shim.c
 * Use:   LD_PRELOAD=/opt/gtpguard/epoll_shim.so valgrind ... gtp-guard-vg
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/epoll.h>
#include <time.h>
#include <limits.h>

int epoll_pwait2(int epfd, struct epoll_event *events,
		 int maxevents, const struct timespec *tmo,
		 const sigset_t *sigmask)
{
	int timeout_ms = -1;

	if (tmo) {
		int64_t ms = tmo->tv_sec * 1000
			   + (tmo->tv_nsec + 999999) / 1000000;
		if (ms > INT_MAX)
			ms = INT_MAX;	/* epoll_pwait takes an int */
		timeout_ms = (int) ms;
	}

	return epoll_pwait(epfd, events, maxevents, timeout_ms, sigmask);
}
