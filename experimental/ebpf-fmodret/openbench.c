// openbench — time N open+close pairs or N fork+exec+wait cycles.
// Benchmark helper for bench.sh.
//
//   openbench open PATH N
//   openbench exec PATH N
//
// Prints one line: "ns_per_op=<float> ok=<n> refused=<n>". An open that fails
// (EPERM from the hook, say) counts as refused, and so does an exec whose child
// could not run PATH. bench.sh asserts those counts, so a configuration that is
// supposed to deny cannot silently be measuring the allow path.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

int main(int argc, char **argv)
{
	if (argc != 4) {
		fprintf(stderr, "usage: openbench open|exec PATH N\n");
		return 2;
	}
	long n = atol(argv[3]);
	if (n <= 0)
		return 2;
	int do_exec = strcmp(argv[1], "exec") == 0;
	if (!do_exec && strcmp(argv[1], "open") != 0)
		return 2;
	long ok = 0, refused = 0;

	double t0 = now_ns();
	for (long i = 0; i < n; i++) {
		if (!do_exec) {
			int fd = open(argv[2], O_RDONLY);
			if (fd >= 0) {
				close(fd);
				ok++;
			} else {
				refused++;
			}
		} else {
			pid_t pid = fork();
			if (pid == 0) {
				char *av[] = { argv[2], NULL };
				execv(argv[2], av);
				_exit(127);
			}
			int st = 0;
			waitpid(pid, &st, 0);
			if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
				ok++;
			else
				refused++;
		}
	}
	double t1 = now_ns();
	printf("ns_per_op=%.1f ok=%ld refused=%ld\n", (t1 - t0) / (double)n, ok, refused);
	return 0;
}
