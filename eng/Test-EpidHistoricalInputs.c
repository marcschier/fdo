/* Copyright (c) marcschier. Licensed under the MIT License. */

#include <stdio.h>
#include "epid/1.1/verifier.h"

static size_t read_fixture(const char *path, void *data, size_t capacity)
{
    FILE *file = fopen(path, "rb");
    if (!file) {
        return 0;
    }

    size_t size = fread(data, 1, capacity, file);
    if (fgetc(file) != EOF || ferror(file)) {
        size = 0;
    }

    fclose(file);
    return size;
}

static int expect_status(const char *case_name, EpidStatus actual, EpidStatus expected)
{
    if (actual == expected) {
        return 1;
    }

    fprintf(stderr, "%s: SDK returned %d (expected %d).\n", case_name, actual, expected);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "Expected historical public key, raw SigRL, and signed SigRL paths.\n");
        return 2;
    }

    Epid11GroupPubKey key;
    Epid11SigRl raw;
    union {
        Epid11SigRl sdk_view;
        unsigned char bytes[208];
    } signed_list;
    size_t raw_size = read_fixture(argv[2], &raw, sizeof(raw));
    size_t signed_size = read_fixture(argv[3], signed_list.bytes, sizeof(signed_list.bytes));
    if (read_fixture(argv[1], &key, sizeof(key)) != sizeof(key) || raw_size != 140 || signed_size != 208) {
        fprintf(stderr, "Unexpected historical EPID 1.1 input sizes.\n");
        return 1;
    }

    Epid11VerifierCtx *verifier = NULL;
    if (!expect_status("historical group key", Epid11VerifierCreate(&key, NULL, &verifier), kEpidNoErr)) {
        return 1;
    }

    int passed = expect_status("truncated raw list",
        Epid11VerifierSetSigRl(verifier, &raw, raw_size - 1), kEpidBadSigRlErr);
    passed &= expect_status("signed list passed directly",
        Epid11VerifierSetSigRl(verifier, &signed_list.sdk_view, signed_size), kEpidBadSigRlErr);

    unsigned char *gid = (unsigned char *)&raw.gid;
    gid[0] ^= 1;
    passed &= expect_status("wrong-group raw list",
        Epid11VerifierSetSigRl(verifier, &raw, raw_size), kEpidBadSigRlErr);
    gid[0] ^= 1;
    passed &= expect_status("historical raw list",
        Epid11VerifierSetSigRl(verifier, &raw, raw_size), kEpidNoErr);
    Epid11VerifierDelete(&verifier);
    if (!passed) {
        return 1;
    }

    puts("Intel EPID 1.1 SDK admitted the archived group key and raw list, not the signed wire wrapper.");
    puts("The SDK rejected truncated and wrong-group lists. No signature or freshness was verified.");
    return 0;
}
