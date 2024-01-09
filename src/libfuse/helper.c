#include "fuse.h"
#include "fuse_lowlevel.h"
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUSE_HELPER_OPT(t, p) \
    { t, offsetof(struct fuse_cmdline_opts, p), 1 }

static const struct fuse_opt fuse_helper_opts[] = {
    FUSE_HELPER_OPT("-h", show_help),
    FUSE_HELPER_OPT("--help", show_help),
    FUSE_HELPER_OPT("-V", show_version),
    FUSE_HELPER_OPT("--version", show_version),
    FUSE_OPT_END
};

static int fuse_helper_opt_proc(void *data, const char *arg, int key,
                                struct fuse_args *outargs)
{
    (void) outargs;
    struct fuse_cmdline_opts *opts = data;

    switch (key) {
    case FUSE_OPT_KEY_NONOPT:
        fprintf(stderr, "fuse: invalid argument `%s'\n", arg);
        return -1;

    default:
        /* Pass through unknown options */
        return 1;
    }
}


int fuse_parse_cmdline(struct fuse_args *args,
                       struct fuse_cmdline_opts *opts)
{
    memset(opts, 0, sizeof(struct fuse_cmdline_opts));

    if (fuse_opt_parse(args, opts, fuse_helper_opts,
                       fuse_helper_opt_proc) == -1)
        return -1;

    return 0;
}

void *virtiofsd_fuse_init(int argc, char *argv[], const struct fuse_operations *op,
                          size_t op_size, void *user_data)
{
    struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
    struct fuse *fuse;
    struct fuse_cmdline_opts opts;
    int res;

    if (fuse_parse_cmdline(&args, &opts) != 0)
        return NULL;

    if (opts.show_version) {
        printf("virtiofsd FUSE library\n");
        return NULL;
    }

    if (opts.show_help) {
        if(args.argv[0][0] != '\0')
            printf("usage: %s [options]\n\n",
                   args.argv[0]);
        printf("FUSE options:\n");
        fuse_lib_help(&args);
        return NULL;
    }

    fuse = fuse_new(&args, op, op_size, user_data);
    fuse_opt_free_args(&args);
    return fuse;
}
