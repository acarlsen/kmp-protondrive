package dev.carlsen.protondrive.sdk.crypto

import dev.carlsen.protondrive.sdk.errors.DecryptionError
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSessionKey
import org.bouncycastle.openpgp.api.OpenPGPCertificate
import org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureGenerator
import org.bouncycastle.openpgp.api.OpenPGPDetachedSignatureProcessor
import org.bouncycastle.openpgp.api.OpenPGPKey
import org.bouncycastle.openpgp.api.OpenPGPMessageGenerator
import org.bouncycastle.openpgp.api.OpenPGPMessageProcessor
import org.bouncycastle.openpgp.api.OpenPGPSignature
import org.bouncycastle.openpgp.api.SignatureParameters
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation
import org.pgpainless.util.SessionKey
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.Date

/**
 * Key material PGPainless (1.7.x and 2.0.x alike) cannot handle: its PublicKeyAlgorithm enum
 * stops at Ed448 (28) and is looked up eagerly - KeyRingInfo, signature validation, signing -
 * so any key ring holding one of these throws NoSuchElementException before doing anything.
 * These are the post-quantum composites (draft-ietf-openpgp-pqc) Proton issues to accounts
 * upgraded to post-quantum encryption: ML-DSA-65+Ed25519 primary keys and
 * ML-KEM-768+X25519 encryption subkeys.
 */
private val pgpainlessUnsupportedAlgorithms = setOf(
    PublicKeyAlgorithmTags.MLDSA65_Ed25519,
    PublicKeyAlgorithmTags.MLDSA87_Ed448,
    PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s,
    PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f,
    PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s,
    PublicKeyAlgorithmTags.MLKEM768_X25519,
    PublicKeyAlgorithmTags.MLKEM1024_X448,
)

private fun Iterator<PGPPublicKey>.hasUnsupportedAlgorithm(): Boolean =
    asSequence().any { it.algorithm in pgpainlessUnsupportedAlgorithms }

/** True if this key can only be used through [BcOpenPgpApi] - see [pgpainlessUnsupportedAlgorithms]. */
internal val PrivateKeyHandle.needsBcApi: Boolean get() = secretKeys.publicKeys.hasUnsupportedAlgorithm()
internal val PublicKeyHandle.needsBcApi: Boolean get() = publicKeys.publicKeys.hasUnsupportedAlgorithm()

/**
 * The [OpenPGPCrypto] operations Drive needs, implemented on BouncyCastle's own high-level
 * OpenPGP API (`org.bouncycastle.openpgp.api`, BC >= 1.81) instead of PGPainless. Used only
 * when a post-quantum key is involved ([needsBcApi]): BC handles v6 keys, SEIPDv2 and the
 * ML-KEM/ML-DSA composites natively, while every classic-key path stays on the long-tested
 * PGPainless code.
 *
 * Mirrors the PGPainless paths' clock handling: signatures are dated by the server clock and
 * verification accepts signatures up to [verifyNotAfter] (server time plus tolerance) rather
 * than the device clock.
 */
internal class BcOpenPgpApi(
    private val now: () -> Date,
    private val verifyNotAfter: () -> Date,
) {
    private val implementation = BcOpenPGPImplementation()

    private fun PrivateKeyHandle.toOpenPgpKey() = OpenPGPKey(freshUnlockedKeys(), implementation)
    private fun PublicKeyHandle.toCertificate() = OpenPGPCertificate(freshPublicKeys(), implementation)

    class Decrypted(val plaintext: ByteArray, val sessionKey: PGPSessionKey?, val verified: VerifyStatus)

    /**
     * Decrypts [message] (armored or binary) with [decryptionKeys] or a known [sessionKey], and
     * verifies its inline signatures - or [detachedSignature] over the plaintext, if given -
     * against [verificationKeys].
     */
    fun decrypt(
        message: InputStream,
        decryptionKeys: List<PrivateKeyHandle> = emptyList(),
        sessionKey: SessionKeyHandle? = null,
        verificationKeys: List<PublicKeyHandle> = emptyList(),
        detachedSignature: InputStream? = null,
    ): Decrypted {
        val processor = OpenPGPMessageProcessor(implementation).verifyNotAfter(verifyNotAfter())
        decryptionKeys.forEach { processor.addDecryptionKey(it.toOpenPgpKey()) }
        sessionKey?.let { processor.setSessionKey(it.toPgpSessionKey()) }
        if (detachedSignature == null) {
            verificationKeys.forEach { processor.addVerificationCertificate(it.toCertificate()) }
        }

        val stream = try {
            processor.process(message)
        } catch (e: Exception) {
            throw DecryptionError("Failed to decrypt message: ${e.message}", e)
        }
        val plaintextOut = ByteArrayOutputStream()
        // Not readBytes(): BC's packet streams report a bogus available() - see decryptSeipdV2WithSessionKey.
        stream.use { it.copyTo(plaintextOut) }
        val plaintext = plaintextOut.toByteArray()
        val result = stream.result

        val verified = when {
            verificationKeys.isEmpty() -> VerifyStatus.NOT_SIGNED
            detachedSignature != null -> verifyDetached(plaintext, detachedSignature, verificationKeys)
            result.signatures.anyValid() -> VerifyStatus.OK
            else -> VerifyStatus.FAILED
        }
        return Decrypted(plaintext, result.sessionKey, verified)
    }

    fun verifyDetached(data: ByteArray, signature: InputStream, verificationKeys: List<PublicKeyHandle>): VerifyStatus {
        val processor = OpenPGPDetachedSignatureProcessor(implementation).verifyNotAfter(verifyNotAfter())
        verificationKeys.forEach { processor.addVerificationCertificate(it.toCertificate()) }
        val signatures = runCatching {
            processor.addSignatures(signature)
            processor.process(ByteArrayInputStream(data))
        }.getOrElse { return VerifyStatus.FAILED }
        return if (signatures.anyValid()) VerifyStatus.OK else VerifyStatus.FAILED
    }

    /** A binary detached signature over [data], or ASCII-armored if [armored]. */
    fun signDetached(data: ByteArray, signingKey: PrivateKeyHandle, armored: Boolean): ByteArray {
        val signatures = OpenPGPDetachedSignatureGenerator(implementation)
            .addSigningKey(signingKey.toOpenPgpKey(), datedSignature())
            .sign(ByteArrayInputStream(data))
        val out = ByteArrayOutputStream()
        if (armored) {
            ArmoredOutputStream.builder().clearHeaders().build(out).use { armorOut ->
                signatures.forEach { it.signature.encode(armorOut) }
            }
        } else {
            signatures.forEach { it.signature.encode(out) }
        }
        return out.toByteArray()
    }

    /** Encrypts [data] to [encryptionKeys], inline-signed by [signingKey] unless it is null. */
    fun encrypt(
        data: ByteArray,
        encryptionKeys: List<PublicKeyHandle>,
        signingKey: PrivateKeyHandle?,
        armored: Boolean,
    ): ByteArray {
        val generator = OpenPGPMessageGenerator(implementation).setArmored(armored)
        encryptionKeys.forEach { generator.addEncryptionCertificate(it.toCertificate()) }
        signingKey?.let { generator.addSigningKey(it.toOpenPgpKey(), datedSignature()) }
        val out = ByteArrayOutputStream()
        generator.open(out).use { it.write(data) }
        return out.toByteArray()
    }

    /** The subkey [encryptSessionKey][OpenPGPCrypto.encryptSessionKey] should wrap a session key for. */
    fun encryptionSubkey(key: PublicKeyHandle): PGPPublicKey =
        key.toCertificate().encryptionKeys.firstOrNull()?.pgpPublicKey
            ?: throw DecryptionError("No encryption-capable subkey found")

    private fun datedSignature(): SignatureParameters.Callback {
        val createdAt = now()
        // Not a SAM: Callback's only method has a default body.
        return object : SignatureParameters.Callback {
            override fun apply(parameters: SignatureParameters) = parameters.setSignatureCreationTime(createdAt)
        }
    }

    private fun List<OpenPGPSignature.OpenPGPDocumentSignature>.anyValid(): Boolean =
        any { runCatching { it.isValid }.getOrDefault(false) }
}

internal fun SessionKeyHandle.toPgpSessionKey() = PGPSessionKey(sessionKey.algorithm.algorithmId, sessionKey.key)

internal fun PGPSessionKey.toSessionKeyHandle() = SessionKeyHandle(SessionKey(this))
