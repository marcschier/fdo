// Copyright (c) marcschier. Licensed under the MIT License.

#if NETSTANDARD2_1
using System.Runtime.InteropServices;

namespace Fdo.Cryptography;

internal sealed partial class FdoDhKeyExchange
{
    private const string OpenSsl = "libcrypto.so.3";
    private const CallingConvention OpenSslCallingConvention = CallingConvention.Cdecl;

    [DllImport(OpenSsl, EntryPoint = "BN_get_rfc3526_prime_2048", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslPrime2048(nint value);
    [DllImport(OpenSsl, EntryPoint = "BN_get_rfc3526_prime_3072", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslPrime3072(nint value);
    [DllImport(OpenSsl, EntryPoint = "BN_new", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslBnNew();
    [DllImport(OpenSsl, EntryPoint = "BN_secure_new", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslBnSecureNew();
    [DllImport(OpenSsl, EntryPoint = "BN_dup", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslBnDuplicate(nint value);
    [DllImport(OpenSsl, EntryPoint = "BN_clear_free", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OpenSslBnClearFree(nint value);
    [DllImport(OpenSsl, EntryPoint = "BN_set_word", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnSetWord(nint value, nuint word);
    [DllImport(OpenSsl, EntryPoint = "BN_sub_word", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnSubtractWord(nint value, nuint word);
    [DllImport(OpenSsl, EntryPoint = "BN_rshift1", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnRightShiftOne(nint result, nint value);
    [DllImport(OpenSsl, EntryPoint = "BN_num_bits", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnBitCount(nint value);
    [DllImport(OpenSsl, EntryPoint = "BN_cmp", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnCompare(nint left, nint right);
    [DllImport(OpenSsl, EntryPoint = "BN_is_word", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnIsWord(nint value, nuint word);
    [DllImport(OpenSsl, EntryPoint = "BN_priv_rand_ex", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnPrivateRandom(
        nint value, int bits, int top, int bottom, uint strength, nint context);
    [DllImport(OpenSsl, EntryPoint = "BN_bin2bn", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern nint OpenSslBnFromBigEndian(byte* bytes, int length, nint value);
    [DllImport(OpenSsl, EntryPoint = "BN_bn2binpad", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslBnToBigEndianPadded(nint value, byte* bytes, int length);
    [DllImport(OpenSsl, EntryPoint = "BN_CTX_new", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslBnContextNew();
    [DllImport(OpenSsl, EntryPoint = "BN_CTX_secure_new", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslBnContextSecureNew();
    [DllImport(OpenSsl, EntryPoint = "BN_CTX_free", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OpenSslBnContextFree(nint context);
    [DllImport(OpenSsl, EntryPoint = "BN_mod_exp", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnModExp(nint result, nint value, nint exponent, nint modulus, nint context);
    [DllImport(OpenSsl, EntryPoint = "BN_mod_exp_mont_consttime", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslBnModExpConstantTime(
        nint result, nint value, nint exponent, nint modulus, nint context, nint montgomery);
    [DllImport(OpenSsl, EntryPoint = "OSSL_PARAM_BLD_new", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslParameterBuilderNew();
    [DllImport(OpenSsl, EntryPoint = "OSSL_PARAM_BLD_free", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OpenSslParameterBuilderFree(nint builder);
    [DllImport(OpenSsl, EntryPoint = "OSSL_PARAM_BLD_push_utf8_string", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslParameterPushString(nint builder, byte* name, byte* value, nuint size);
    [DllImport(OpenSsl, EntryPoint = "OSSL_PARAM_BLD_push_BN", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslParameterPushBigNumber(nint builder, byte* name, nint value);
    [DllImport(OpenSsl, EntryPoint = "OSSL_PARAM_BLD_push_uint", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslParameterPushUInt(nint builder, byte* name, uint value);
    [DllImport(OpenSsl, EntryPoint = "OSSL_PARAM_BLD_to_param", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslParameterBuilderToParameters(nint builder);
    [DllImport(OpenSsl, EntryPoint = "OSSL_PARAM_free", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OpenSslParametersFree(nint parameters);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_CTX_new_from_name", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern nint OpenSslKeyContextFromName(nint library, byte* name, nint properties);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_CTX_new_from_pkey", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern nint OpenSslKeyContextFromKey(nint library, SafeOpenSslKey key, nint properties);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_CTX_free", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OpenSslKeyContextFree(nint context);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_CTX_set_params", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslKeyContextSetParameters(nint context, nint parameters);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_fromdata_init", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslKeyFromDataInit(nint context);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_fromdata", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslKeyFromData(nint context, out nint key, int selection, nint parameters);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_get_bn_param", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslKeyGetBigNumber(SafeOpenSslKey key, byte* name, out nint value);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_free", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern void OpenSslKeyFree(nint key);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_public_check", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslKeyPublicCheck(nint context);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_pairwise_check", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslKeyPairwiseCheck(nint context);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_derive_init", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslKeyDeriveInit(nint context);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_derive_set_peer", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int OpenSslKeyDeriveSetPeer(nint context, SafeOpenSslKey peer);
    [DllImport(OpenSsl, EntryPoint = "EVP_PKEY_derive", CallingConvention = OpenSslCallingConvention)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static unsafe extern int OpenSslKeyDerive(nint context, byte* secret, ref nuint length);
}
#endif
