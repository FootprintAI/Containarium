// uringopen — open PATH with an io_uring IORING_OP_OPENAT and report the result.
// Test helper for test.sh: io_uring opens reach security_file_open without a
// normal open(2) syscall, and the async variant runs the open in an io-wq worker
// instead of the submitting thread. Raw syscalls, no liburing dependency.
//
//   uringopen PATH [async]
//
// exit 0: opened. exit 1: the open was refused (the reason is printed).
// exit 3: io_uring itself is unavailable or failed, which proves nothing.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: uringopen PATH [async]\n");
		return 2;
	}
	int async = argc > 2 && strcmp(argv[2], "async") == 0;

	struct io_uring_params p;
	memset(&p, 0, sizeof(p));
	int fd = (int)syscall(__NR_io_uring_setup, 4, &p);
	if (fd < 0) {
		fprintf(stderr, "io_uring unavailable: %s\n", strerror(errno));
		return 3;
	}

	size_t sqsz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
	size_t cqsz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	int single = p.features & IORING_FEAT_SINGLE_MMAP;
	if (single) {
		if (cqsz > sqsz)
			sqsz = cqsz;
		cqsz = sqsz;
	}
	char *sq = mmap(NULL, sqsz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
	char *cq = single ? sq : mmap(NULL, cqsz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
	struct io_uring_sqe *sqes = mmap(NULL, p.sq_entries * sizeof(*sqes), PROT_READ | PROT_WRITE,
					 MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
	if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED) {
		fprintf(stderr, "io_uring mmap failed: %s\n", strerror(errno));
		return 3;
	}

	_Atomic unsigned *sqtail = (_Atomic unsigned *)(sq + p.sq_off.tail);
	unsigned sqmask = *(unsigned *)(sq + p.sq_off.ring_mask);
	unsigned *array = (unsigned *)(sq + p.sq_off.array);
	unsigned tail = atomic_load_explicit(sqtail, memory_order_relaxed);
	unsigned idx = tail & sqmask;

	struct io_uring_sqe *s = &sqes[idx];
	memset(s, 0, sizeof(*s));
	s->opcode = IORING_OP_OPENAT;
	s->fd = AT_FDCWD;
	s->addr = (unsigned long)argv[1];
	s->open_flags = O_RDONLY;
	if (async)
		s->flags = IOSQE_ASYNC; // punt to an io-wq worker
	array[idx] = idx;
	atomic_store_explicit(sqtail, tail + 1, memory_order_release);

	if (syscall(__NR_io_uring_enter, fd, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0) < 0) {
		fprintf(stderr, "io_uring_enter failed: %s\n", strerror(errno));
		return 3;
	}

	_Atomic unsigned *cqtail = (_Atomic unsigned *)(cq + p.cq_off.tail);
	unsigned *cqhead = (unsigned *)(cq + p.cq_off.head);
	unsigned cqmask = *(unsigned *)(cq + p.cq_off.ring_mask);
	struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
	if (atomic_load_explicit(cqtail, memory_order_acquire) == *cqhead) {
		fprintf(stderr, "no completion was posted\n");
		return 3;
	}
	int res = cqes[*cqhead & cqmask].res;
	if (res < 0) {
		printf("openat refused: %s\n", strerror(-res));
		return 1;
	}
	printf("openat ok fd=%d\n", res);
	return 0;
}
