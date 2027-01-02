package dev.carlsen.protondrive.sdk.crypto

import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * A device clock skewed from Proton's must not leak into key/signature dates or validity
 * checks once [ServerClock] has been synced (proton-sdk commit 8a44654 fixed the same problem
 * in the JS CLI). "Server" here is the real system clock; the device clock is skewed by an hour.
 */
class ClockSkewTest {

    private val server: OpenPGPCrypto = PGPainlessOpenPGPCrypto()
    private val data = "hello drive".encodeToByteArray()

    private fun skewedDeviceClock(skew: Duration) = object : Clock {
        override fun now(): Instant = Clock.System.now() + skew
    }

    /** A crypto engine on a device whose clock is off by [skew]; synced to the server clock unless [synced] is false. */
    private fun device(skew: Duration, synced: Boolean = true): OpenPGPCrypto {
        val clock = ServerClock(skewedDeviceClock(skew))
        if (synced) clock.update(Clock.System.now())
        return PGPainlessOpenPGPCrypto(clock)
    }

    private fun assertNearServerTime(date: java.util.Date, what: String) {
        val driftMs = abs(date.time - System.currentTimeMillis())
        assertTrue(driftMs < 60_000, "$what is ${driftMs}ms off server time")
    }

    @Test
    fun `device clock ahead - generated keys and their self-signatures are dated by server time`() {
        val key = device(skew = 1.hours).generateKey("pass").privateKey.secretKeys
        key.publicKeys.forEach { publicKey ->
            assertNearServerTime(publicKey.creationTime, "key creation time")
            publicKey.signatures.forEach { sig -> assertNearServerTime((sig as PGPSignature).creationTime, "self-signature") }
        }
    }

    @Test
    fun `device clock ahead - signatures are dated by server time`() {
        val crypto = device(skew = 1.hours)
        val key = crypto.generateKey("pass").privateKey
        val signature = BcPGPObjectFactory(crypto.signDetached(data, key)).nextObject()
        val created = (signature as org.bouncycastle.openpgp.PGPSignatureList)[0].creationTime
        assertNearServerTime(created, "signature creation time")
    }

    @Test
    fun `device clock ahead - other clients can verify what it signed`() {
        val crypto = device(skew = 1.hours)
        val key = crypto.generateKey("pass").privateKey
        val signature = crypto.signDetached(data, key)
        assertEquals(VerifyStatus.OK, server.verifyDetached(data, signature, listOf(key.toPublicKeyHandle())).verified)
    }

    @Test
    fun `device clock behind - verifies fresh signatures from other clients`() {
        val signer = server.generateKey("pass").privateKey
        val signature = server.signDetached(data, signer)
        val result = device(skew = -1.hours).verifyDetached(data, signature, listOf(signer.toPublicKeyHandle()))
        assertEquals(VerifyStatus.OK, result.verified)
    }

    @Test
    fun `device clock behind and unsynced - fresh signatures from other clients fail (the bug)`() {
        val signer = server.generateKey("pass").privateKey
        val signature = server.signDetached(data, signer)
        val result = device(skew = -1.hours, synced = false).verifyDetached(data, signature, listOf(signer.toPublicKeyHandle()))
        assertEquals(VerifyStatus.FAILED, result.verified)
    }

    @Test
    fun `device clock behind - encrypts to and signs with keys created at server time`() {
        val crypto = device(skew = -1.hours)
        val recipient = server.generateKey("pass").privateKey
        val ownKey = crypto.generateKey("pass").privateKey

        val armored = crypto.encryptAndSignArmored(data, listOf(recipient.toPublicKeyHandle()), ownKey)
        val decrypted = server.decryptArmoredAndVerify(armored, listOf(recipient), listOf(ownKey.toPublicKeyHandle()))

        assertContentEquals(data, decrypted.data)
        assertEquals(VerifyStatus.OK, decrypted.verified)
    }

    /**
     * Unlike [device], which fakes the device clock, this moves the *server* away from the real
     * clock - the only way to also skew the `new Date()` calls inside PGPainless/BouncyCastle.
     */
    private fun realDevice(serverOffset: Duration): OpenPGPCrypto =
        PGPainlessOpenPGPCrypto(ServerClock().apply { update(Clock.System.now() + serverOffset) })

    /**
     * What creating a folder/file and then reading it back does with the freshly generated node key.
     * [verifies] is false when the device clock is behind: PGPainless then reports any fresh
     * signature as not yet valid, whatever `verifyNotAfter` says.
     */
    private fun assertNewKeyIsUsable(crypto: OpenPGPCrypto, what: String, verifies: Boolean) {
        val generated = crypto.generateKey("pass")
        val key = crypto.decryptKey(generated.armoredKey, "pass")
        val publicKey = key.toPublicKeyHandle()

        val hashKey = crypto.encryptAndSignArmored(data, listOf(publicKey), key)
        val decrypted = crypto.decryptArmoredAndVerify(hashKey, listOf(key), listOf(publicKey))
        assertContentEquals(data, decrypted.data, what)
        if (verifies) assertEquals(VerifyStatus.OK, decrypted.verified, what)

        val sessionKey = crypto.generateSessionKey()
        val contentKeyPacket = crypto.encryptSessionKey(sessionKey, listOf(publicKey))
        assertContentEquals(sessionKey.rawBytes, crypto.decryptSessionKey(contentKeyPacket, listOf(key)).rawBytes, what)
        val signature = crypto.signArmoredDetached(sessionKey.rawBytes, key)
        if (verifies) {
            assertEquals(VerifyStatus.OK, crypto.verifyArmoredDetached(sessionKey.rawBytes, signature, listOf(publicKey)).verified, what)
        }
    }

    @Test
    fun `new keys are usable right away when the device clock is ahead`() {
        listOf((-1).hours, (-5).seconds, (-1200).milliseconds).forEach { assertNewKeyIsUsable(realDevice(it), "server offset $it", verifies = true) }
    }

    @Test
    fun `new keys are usable right away when the device clock is behind`() {
        listOf(1.hours, 5.seconds, 1200.milliseconds).forEach { assertNewKeyIsUsable(realDevice(it), "server offset $it", verifies = false) }
    }

    @Test
    fun `new keys are never dated after the server or device clock`() {
        listOf((-1).hours, 1.hours).forEach { offset ->
            val key = realDevice(offset).generateKey("pass").privateKey.secretKeys
            val latest = System.currentTimeMillis() + minOf(offset, Duration.ZERO).inWholeMilliseconds
            key.publicKeys.forEach { publicKey ->
                assertTrue(publicKey.creationTime.time <= latest, "key creation time, server offset $offset")
                publicKey.signatures.forEach { sig ->
                    assertEquals(publicKey.creationTime, (sig as PGPSignature).creationTime, "self-signature, server offset $offset")
                }
            }
        }
    }

    /** Every response re-syncs the clock from a whole-second header, so it can step back between two operations. */
    @Test
    fun `server clock stepping back after key generation`() {
        val clock = ServerClock()
        val crypto = PGPainlessOpenPGPCrypto(clock)
        val key = crypto.generateKey("pass").privateKey
        val publicKey = key.toPublicKeyHandle()
        clock.update(Clock.System.now() - 1500.milliseconds)

        val message = crypto.encryptAndSignArmored(data, listOf(publicKey), key)

        assertEquals(VerifyStatus.OK, crypto.decryptArmoredAndVerify(message, listOf(key), listOf(publicKey)).verified)
    }

    /** Accounts with a post-quantum address key encrypt to and sign for classic node keys through [BcOpenPgpApi]. */
    @Test
    fun `new keys are usable alongside post-quantum keys`() {
        listOf((-1).hours, 1.hours).forEach { offset ->
            val crypto = realDevice(offset)
            val pqcKey = crypto.decryptKey(PqcFixtures.ARMORED_KEY, PqcFixtures.PASSPHRASE)
            val nodeKey = crypto.generateKey("pass").privateKey

            val message = crypto.encryptAndSignArmored(data, listOf(nodeKey.toPublicKeyHandle()), pqcKey)

            val decrypted = crypto.decryptArmoredAndVerify(message, listOf(nodeKey), listOf(pqcKey.toPublicKeyHandle()))
            assertContentEquals(data, decrypted.data, "server offset $offset")
            assertEquals(VerifyStatus.OK, decrypted.verified, "server offset $offset")
        }
    }
}
