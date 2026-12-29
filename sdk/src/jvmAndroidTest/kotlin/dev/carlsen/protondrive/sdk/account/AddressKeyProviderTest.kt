package dev.carlsen.protondrive.sdk.account

import dev.carlsen.protondrive.sdk.SdkEvents
import dev.carlsen.protondrive.sdk.apiService.DriveAPIService
import dev.carlsen.protondrive.sdk.apiService.ErrorCode
import dev.carlsen.protondrive.sdk.auth.ProtonSrp
import dev.carlsen.protondrive.sdk.crypto.PGPainlessOpenPGPCrypto
import dev.carlsen.protondrive.sdk.crypto.toPublicKeyHandle
import dev.carlsen.protondrive.sdk.testing.FakeHttpClient
import dev.carlsen.protondrive.sdk.testing.FakeJsonResponse
import dev.carlsen.protondrive.sdk.testing.FakeTelemetry
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.encodeToJsonElement
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** Keys the current password can't open must be dropped, not passed on to fail a later decryption. */
class AddressKeyProviderTest {

    private val crypto = PGPainlessOpenPGPCrypto()
    private val current = crypto.generateKey("current")
    private val stale = crypto.generateKey("old")

    private fun provider(userKeys: List<UserKeyDto>, addressKeys: List<AddressKeyDto>): AddressKeyProvider {
        val http = FakeHttpClient()
        val users = UsersResponse(ErrorCode.OK, UserDto(id = "user", keys = userKeys))
        val addresses = AddressesResponse(ErrorCode.OK, listOf(AddressDto("addr", "user@example.com", addressKeys)))
        http.enqueueResponse(FakeJsonResponse(200, body = Json.encodeToJsonElement(users)))
        http.enqueueResponse(FakeJsonResponse(200, body = Json.encodeToJsonElement(addresses)))
        val telemetry = FakeTelemetry()
        return AddressKeyProvider(
            DriveAPIService(telemetry, SdkEvents(telemetry), http, "https://api.example", "en"),
            crypto,
        )
    }

    private val currentUserKey = UserKeyDto("u1", current.armoredKey, primary = 1, active = 1)
    private val staleUserKey = UserKeyDto("u2", stale.armoredKey, primary = 0, active = 0)

    @Test
    fun `a stale legacy address key does not break decryption with the good one`() = runTest {
        val keys = provider(
            listOf(currentUserKey),
            listOf(
                AddressKeyDto("a1", current.armoredKey, primary = 1),
                AddressKeyDto("a2", stale.armoredKey),
            ),
        ).getOwnAddresses("current").single().keys

        val message = crypto.encryptAndSignArmored(
            "x".encodeToByteArray(), listOf(current.privateKey.toPublicKeyHandle()), current.privateKey,
        )
        assertEquals(32, crypto.decryptArmoredSessionKey(message, keys).rawBytes.size)
        assertEquals(1, keys.size)
    }

    @Test
    fun `a stale user key does not stop token-protected address keys from unlocking`() = runTest {
        val addressKey = crypto.generateKey("token-passphrase")
        val token = crypto.encryptAndSignDetachedArmored(
            "token-passphrase".encodeToByteArray(), listOf(current.privateKey.toPublicKeyHandle()), current.privateKey,
        )
        val keys = provider(
            listOf(currentUserKey, staleUserKey),
            listOf(AddressKeyDto("a1", addressKey.armoredKey, token.armoredData, token.armoredSignature, primary = 1)),
        ).getOwnAddresses("current").single().keys

        assertEquals(1, keys.size)
    }

    @Test
    fun `in two-password mode the mailbox password unlocks the keys and the login password does not`() = runTest {
        val salt = ProtonSrp.generateKeySalt()
        val mailboxKeyPassword = ProtonSrp.computeKeyPassword("mailbox".encodeToByteArray(), salt)
        val loginKeyPassword = ProtonSrp.computeKeyPassword("login".encodeToByteArray(), salt)
        val key = crypto.generateKey(mailboxKeyPassword).armoredKey

        suspend fun unlockedWith(keyPassword: String) = provider(
            listOf(UserKeyDto("u1", key, primary = 1, active = 1)),
            listOf(AddressKeyDto("a1", key, primary = 1)),
        ).getOwnAddresses(keyPassword).single().keys.size

        assertEquals(1, unlockedWith(mailboxKeyPassword))
        assertEquals(0, unlockedWith(loginKeyPassword))
    }

    @Test
    fun `a wrong key password yields no keys`() = runTest {
        val keys = provider(listOf(currentUserKey), listOf(AddressKeyDto("a1", current.armoredKey, primary = 1)))
            .getOwnAddresses("wrong").single().keys

        assertContentEquals(emptyList(), keys)
    }
}
