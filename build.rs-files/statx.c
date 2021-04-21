// We just need to check whether statx() can be found in the libc, so we can
// define the interface here without including header files.
// (They are irrelevant for the Rust binding anyway, all they could do is give
// us a warning for an implicit declaration of `statx()`, because it is not in
// the header file.)

// (We do want NULL, though.)
#include <stddef.h>

struct statx;

int statx(int fd, const char *restrict pathname, int flags, unsigned int mask,
          struct statx *restrict statxbuf);

int main(void)
{
    return statx(0, NULL, 0, 0, NULL);
}
