/* Copyright (c) marcschier. Licensed under the MIT License. */

#include <stdio.h>
#include "epid/1.1/file_parser.h"
#include "epid/1.1/verifier.h"
#include "epid/file_parser.h"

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
    if (argc != 7) {
        fprintf(stderr, "Expected historical input paths and SDK issuer-file control paths.\n");
        return 2;
    }

    Epid11GroupPubKey key;
    Epid11SigRl raw;
    union {
        Epid11SigRl sdk_view;
        unsigned char bytes[208];
    } signed_list;
    unsigned char legacy_certificate[392];
    EpidCaCertificate sample_ca;
    unsigned char sample_group_file[1024];
    size_t raw_size = read_fixture(argv[2], &raw, sizeof(raw));
    size_t signed_size = read_fixture(argv[3], signed_list.bytes, sizeof(signed_list.bytes));
    size_t sample_size = read_fixture(argv[6], sample_group_file, sizeof(sample_group_file));
    if (read_fixture(argv[1], &key, sizeof(key)) != sizeof(key) || raw_size != 140 ||
        signed_size != sizeof(signed_list.bytes) ||
        read_fixture(argv[4], legacy_certificate, sizeof(legacy_certificate)) != sizeof(legacy_certificate) ||
        read_fixture(argv[5], &sample_ca, sizeof(sample_ca)) != sizeof(sample_ca) || !sample_size) {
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
    puts("The SDK rejected truncated and wrong-group lists.");

    GroupPubKey sample_key;
    if (!expect_status("SDK issuer-file control",
            EpidParseGroupPubKeyFile(sample_group_file, sample_size, &sample_ca, &sample_key), kEpidNoErr)) {
        return 1;
    }

    /* The SDK sample CA is a parser control, not an issuer for the historical FDO group. */
    Epid11GroupPubKey parsed;
    size_t parsed_size = 0;
    passed = expect_status("historical signed group file",
        Epid11ParseGroupPubKeyFile(legacy_certificate, sizeof(legacy_certificate), &sample_ca, &parsed),
        kEpidBadArgErr);
    passed &= expect_status("historical signed SigRL file",
        Epid11ParseSigRlFile(signed_list.bytes, signed_size, &sample_ca, NULL, &parsed_size), kEpidBadArgErr);
    if (!passed) {
        return 1;
    }

    puts("The SDK issuer-file parser accepted its sample and rejected the unmodified historical FDO wrappers.");
    puts("No historical signature, issuer trust, or freshness was verified.");
    return 0;
}
