package dev.carlsen.protondrive.sdk.crypto

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * Accounts upgraded to post-quantum encryption get a new primary address key of
 * [PqcFixtures]' shape, and their share passphrases are encrypted to it - listing files then
 * failed with PGPainless' "No working decryption method found" because BouncyCastle < 1.83
 * couldn't parse the key at all, so AddressKeyProvider silently dropped it.
 */
class PqcInteropTest {

    private val crypto = PGPainlessOpenPGPCrypto()
    private val key by lazy { crypto.decryptKey(PqcFixtures.ARMORED_KEY, PqcFixtures.PASSPHRASE) }

    /** The getMyFilesRoot() path: session key from the share passphrase, then decrypt + verify the detached signature. */
    @Test
    fun decryptsSharePassphraseEncryptedToPqcKey() {
        val sessionKey = crypto.decryptArmoredSessionKey(PqcFixtures.ARMORED_PASSPHRASE, listOf(key))
        val result = crypto.decryptArmoredAndVerifyDetached(
            PqcFixtures.ARMORED_PASSPHRASE,
            PqcFixtures.ARMORED_PASSPHRASE_SIGNATURE,
            sessionKey,
            listOf(key.toPublicKeyHandle()),
        )
        assertEquals(PqcFixtures.NODE_PASSPHRASE, result.data.toString(Charsets.UTF_8))
        assertEquals(VerifyStatus.OK, result.verified)
    }

    /** The AddressKeyProvider path: an address-key Token encrypted to and signed by a (PQC) user key. */
    @Test
    fun decryptsAndVerifiesWithPqcKey() {
        val result = crypto.decryptArmoredAndVerifyDetachedWithKey(
            PqcFixtures.ARMORED_PASSPHRASE,
            PqcFixtures.ARMORED_PASSPHRASE_SIGNATURE,
            listOf(key),
            listOf(key.toPublicKeyHandle()),
        )
        assertEquals(PqcFixtures.NODE_PASSPHRASE, result.data.toString(Charsets.UTF_8))
        assertEquals(VerifyStatus.OK, result.verified)
    }

    @Test
    fun decryptsBarePkeskContentKeyPacketForPqcKey() {
        val sessionKey = crypto.decryptSessionKey(
            Base64.getDecoder().decode(PqcFixtures.CONTENT_KEY_PACKET_BASE64),
            listOf(key),
        )
        assertContentEquals(Base64.getDecoder().decode(PqcFixtures.SESSION_KEY_BASE64), sessionKey.rawBytes)
    }

    /** DriveClient signs with the primary address key - after the upgrade, that's the ML-DSA one. */
    @Test
    fun signsAndVerifiesWithPqcKey() {
        val data = "manifest".toByteArray()
        val signature = crypto.signArmoredDetached(data, key)
        assertEquals(VerifyStatus.OK, crypto.verifyArmoredDetached(data, signature, listOf(key.toPublicKeyHandle())).verified)
    }

    /**
     * An upgraded account keeps its classic address keys next to the new PQC primary, so the
     * key lists hold both - and older shares/signatures still target the classic key. Having a
     * PQC key in the list routes the call through BC; classic material must keep working there.
     */
    @Test
    fun handlesClassicMaterialAlongsidePqcKeys() {
        val classic = crypto.generateKey("classic-passphrase").let { crypto.decryptKey(it.armoredKey, "classic-passphrase") }
        val keys = listOf(key, classic)
        val publicKeys = keys.map { it.toPublicKeyHandle() }

        val encrypted = crypto.encryptAndSignDetachedArmored("legacy".toByteArray(), listOf(classic.toPublicKeyHandle()), classic)
        val sessionKey = crypto.decryptArmoredSessionKey(encrypted.armoredData, keys)
        val result = crypto.decryptArmoredAndVerifyDetached(encrypted.armoredData, encrypted.armoredSignature, sessionKey, publicKeys)
        assertEquals("legacy", result.data.toString(Charsets.UTF_8))
        assertEquals(VerifyStatus.OK, result.verified)

        val inline = crypto.encryptAndSignArmored("inline".toByteArray(), listOf(classic.toPublicKeyHandle()), classic)
        assertEquals(VerifyStatus.OK, crypto.decryptArmoredAndVerify(inline, keys, publicKeys).verified)

        val forged = crypto.signArmoredDetached("other data".toByteArray(), classic)
        assertEquals(VerifyStatus.FAILED, crypto.verifyArmoredDetached("data".toByteArray(), forged, publicKeys).verified)
    }

    /** Re-wrapping session keys and passphrases for a PQC recipient (e.g. moves into a share). */
    @Test
    fun encryptsToPqcKey() {
        val sessionKey = crypto.generateSessionKey()
        val packet = crypto.encryptSessionKey(sessionKey, listOf(key.toPublicKeyHandle()))
        assertContentEquals(sessionKey.rawBytes, crypto.decryptSessionKey(packet, listOf(key)).rawBytes)

        val encrypted = crypto.encryptAndSignDetachedArmored("secret".toByteArray(), listOf(key.toPublicKeyHandle()), key)
        val result = crypto.decryptArmoredAndVerifyDetachedWithKey(
            encrypted.armoredData, encrypted.armoredSignature, listOf(key), listOf(key.toPublicKeyHandle()),
        )
        assertEquals("secret", result.data.toString(Charsets.UTF_8))
        assertEquals(VerifyStatus.OK, result.verified)
    }
}
