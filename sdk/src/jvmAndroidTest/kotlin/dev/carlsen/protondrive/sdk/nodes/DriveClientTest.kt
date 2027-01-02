@file:OptIn(ExperimentalStdlibApi::class)

package dev.carlsen.protondrive.sdk.nodes

import dev.carlsen.protondrive.sdk.SdkEvents
import dev.carlsen.protondrive.sdk.account.ResolvedAddress
import dev.carlsen.protondrive.sdk.apiService.APICodeError
import dev.carlsen.protondrive.sdk.apiService.DriveAPIService
import dev.carlsen.protondrive.sdk.apiService.ErrorCode
import dev.carlsen.protondrive.sdk.crypto.OpenPGPCrypto
import dev.carlsen.protondrive.sdk.crypto.PGPainlessOpenPGPCrypto
import dev.carlsen.protondrive.sdk.crypto.hmacSha256
import dev.carlsen.protondrive.sdk.crypto.toPublicKeyHandle
import dev.carlsen.protondrive.sdk.errors.NodeWithSameNameExistsValidationError
import dev.carlsen.protondrive.sdk.errors.ValidationError
import dev.carlsen.protondrive.sdk.testing.FakeHttpClient
import dev.carlsen.protondrive.sdk.testing.FakeJsonResponse
import dev.carlsen.protondrive.sdk.testing.FakeTelemetry
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.io.Buffer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Covers the createFolder/listChildren collision-detection behavior added to handle a real
 * production symptom: a name-hash collision against an orphaned, undecryptable sibling link
 * (debris from an earlier interrupted operation) makes the server return a confusing
 * crypto-verification error on an unmapped code instead of the well-known ALREADY_EXISTS - see
 * the "orphaned debris" comment on listChildren and the try/catch in createFolder.
 */
class DriveClientTest {

    private val crypto: OpenPGPCrypto = PGPainlessOpenPGPCrypto()
    private val addressEmail = "user@example.com"
    private val volumeId = "volume1"
    private val rootLinkId = "root-link"

    private fun newClient(httpClient: FakeHttpClient, address: ResolvedAddress): DriveClient {
        val telemetry = FakeTelemetry()
        val apiService = DriveAPIService(
            telemetry = telemetry,
            sdkEvents = SdkEvents(telemetry),
            httpClient = httpClient,
            baseUrl = "https://api.example",
            language = "en",
        )
        return DriveClient(apiService, crypto, listOf(address), telemetry)
    }

    /** Builds a my-files bootstrap fixture: an address key, a share key, and the root folder's own key/hashKey - everything [DriveClient.getMyFilesRoot] needs to decrypt successfully. */
    private fun buildRootBootstrap(): Pair<ResolvedAddress, FakeJsonResponse> {
        val addressKey = crypto.generateKey(crypto.generatePassphrase())
        val address = ResolvedAddress(addressId = "addr1", email = addressEmail, keys = listOf(addressKey.privateKey))

        val sharePassphrase = crypto.generatePassphrase()
        val shareKey = crypto.generateKey(sharePassphrase)
        val shareEncryptedPassphrase = crypto.encryptAndSignDetachedArmored(
            sharePassphrase.toByteArray(Charsets.UTF_8),
            listOf(addressKey.privateKey.toPublicKeyHandle()),
            addressKey.privateKey,
        )

        val rootPassphrase = crypto.generatePassphrase()
        val rootKey = crypto.generateKey(rootPassphrase)
        val rootEncryptedPassphrase = crypto.encryptAndSignDetachedArmored(
            rootPassphrase.toByteArray(Charsets.UTF_8),
            listOf(shareKey.privateKey.toPublicKeyHandle()),
            addressKey.privateKey,
        )
        val rootArmoredName = crypto.encryptAndSignArmored(
            "root".toByteArray(Charsets.UTF_8),
            listOf(shareKey.privateKey.toPublicKeyHandle()),
            addressKey.privateKey,
        )
        val rootHashKeyMaterial = crypto.generatePassphrase().toByteArray(Charsets.UTF_8)
        val rootArmoredHashKey = crypto.encryptAndSignArmored(
            rootHashKeyMaterial,
            listOf(rootKey.privateKey.toPublicKeyHandle()),
            rootKey.privateKey,
        )

        val bootstrapBody = PrimaryRootShareResponse(
            code = ErrorCode.OK,
            volume = VolumeDto(volumeId = volumeId),
            share = ShareDto(
                shareId = "share1",
                creatorEmail = addressEmail,
                key = shareKey.armoredKey,
                passphrase = shareEncryptedPassphrase.armoredData,
                passphraseSignature = shareEncryptedPassphrase.armoredSignature,
                addressId = address.addressId,
            ),
            link = LinkDetails(
                link = LinkDto(
                    linkId = rootLinkId,
                    type = NodeType.FOLDER,
                    parentLinkId = null,
                    modifyTime = 0,
                    name = rootArmoredName,
                    nodeKey = rootKey.armoredKey,
                    nodePassphrase = rootEncryptedPassphrase.armoredData,
                    nodePassphraseSignature = rootEncryptedPassphrase.armoredSignature,
                    signatureEmail = addressEmail,
                ),
                folder = FolderDto(nodeHashKey = rootArmoredHashKey, xAttr = null),
            ),
        )
        val response = FakeJsonResponse(status = 200, body = Json.encodeToJsonElement(bootstrapBody))
        return address to response
    }

    private fun errorBody(code: Int, message: String) = buildJsonObject {
        put("Code", code)
        put("Error", message)
    }

    /** An undecryptable sibling link - garbage crypto fields, but a real (matching) NameHash. */
    private fun orphanLinkDetails(linkId: String, nameHash: String) = LinkDetails(
        link = LinkDto(
            linkId = linkId,
            type = NodeType.FOLDER,
            parentLinkId = rootLinkId,
            modifyTime = 0,
            name = "not a valid armored message",
            nameHash = nameHash,
            nodeKey = "not a valid armored key",
            nodePassphrase = "not a valid armored message",
            nodePassphraseSignature = "not a valid armored signature",
            signatureEmail = addressEmail,
        ),
        folder = FolderDto(nodeHashKey = null, xAttr = null),
    )

    @Test
    fun `listChildren surfaces an undecryptable sibling with its plaintext NameHash`() = runTest {
        val (address, bootstrapResponse) = buildRootBootstrap()
        val httpClient = FakeHttpClient()
        httpClient.enqueueResponse(bootstrapResponse)
        val client = newClient(httpClient, address)
        val root = client.getMyFilesRoot()

        httpClient.enqueueResponse(
            FakeJsonResponse(
                status = 200,
                body = Json.encodeToJsonElement(ListChildrenResponse(code = ErrorCode.OK, linkIds = listOf("orphan-1"), more = false)),
            ),
        )
        httpClient.enqueueResponse(
            FakeJsonResponse(
                status = 200,
                body = Json.encodeToJsonElement(
                    LoadLinksResponse(code = ErrorCode.OK, links = listOf(orphanLinkDetails("orphan-1", "orphan-hash"))),
                ),
            ),
        )

        val children = client.listChildren(root)

        assertEquals(1, children.size)
        assertTrue(children.single().name.startsWith("<undecryptable:"))
        assertEquals("orphan-hash", children.single().hash)
    }

    @Test
    fun `createFolder detects a hash collision with an undecryptable sibling and throws NodeWithSameNameExistsValidationError`() = runTest {
        val (address, bootstrapResponse) = buildRootBootstrap()
        val httpClient = FakeHttpClient()
        httpClient.enqueueResponse(bootstrapResponse)
        val client = newClient(httpClient, address)
        val root = client.getMyFilesRoot()

        val folderName = "New Folder"
        val expectedHash = hmacSha256(root.hashKey!!, folderName.toByteArray(Charsets.UTF_8)).toHexString()

        // The create attempt itself fails with the confusing, unmapped error the server
        // actually returns for this collision (see production symptom in the linked issue).
        httpClient.enqueueResponse(
            FakeJsonResponse(
                status = 200,
                body = errorBody(999999, "Could not verify the nodeKey was used for encrypting xAttr, nodeHashKey"),
            ),
        )
        httpClient.enqueueResponse(
            FakeJsonResponse(
                status = 200,
                body = Json.encodeToJsonElement(ListChildrenResponse(code = ErrorCode.OK, linkIds = listOf("orphan-1"), more = false)),
            ),
        )
        httpClient.enqueueResponse(
            FakeJsonResponse(
                status = 200,
                body = Json.encodeToJsonElement(
                    LoadLinksResponse(code = ErrorCode.OK, links = listOf(orphanLinkDetails("orphan-1", expectedHash))),
                ),
            ),
        )

        val error = assertFailsWith<NodeWithSameNameExistsValidationError> {
            client.createFolder(root, folderName)
        }
        assertEquals("orphan-1", error.existingNodeUid)
    }

    @Test
    fun `createFolder rethrows the original error when no collision is found`() = runTest {
        val (address, bootstrapResponse) = buildRootBootstrap()
        val httpClient = FakeHttpClient()
        httpClient.enqueueResponse(bootstrapResponse)
        val client = newClient(httpClient, address)
        val root = client.getMyFilesRoot()

        httpClient.enqueueResponse(
            FakeJsonResponse(status = 200, body = errorBody(999999, "some other genuine failure")),
        )
        // No siblings at all - listChildren returns early without a loadLinks call.
        httpClient.enqueueResponse(
            FakeJsonResponse(
                status = 200,
                body = Json.encodeToJsonElement(ListChildrenResponse(code = ErrorCode.OK, linkIds = emptyList(), more = false)),
            ),
        )

        val error = assertFailsWith<APICodeError> {
            client.createFolder(root, "New Folder")
        }
        assertEquals("some other genuine failure", error.message)
    }

    private inline fun <reified T> ok(body: T) = FakeJsonResponse(status = 200, body = Json.encodeToJsonElement(body))

    private fun conflictResponse(linkId: String, revisionId: String? = null, draftRevisionId: String? = null) = FakeJsonResponse(
        status = 422,
        body = buildJsonObject {
            put("Code", ErrorCode.ALREADY_EXISTS)
            put("Error", "Draft revision already exists for this link")
            put(
                "Details",
                buildJsonObject {
                    put("ConflictLinkID", linkId)
                    put("ConflictRevisionID", revisionId)
                    put("ConflictDraftRevisionID", draftRevisionId)
                },
            )
        },
    )

    private fun deleteResult(linkId: String, code: Int = ErrorCode.OK) =
        ok(MultiLinkResponse(code = ErrorCode.OK_MANY, responses = listOf(LinkOperationResult(linkId, LinkOperationStatus(code)))))

    private fun createdFile() = ok(CreateFileResponse(ErrorCode.OK, CreatedFileDto(id = "file-1", revisionId = "rev-1")))

    private fun createdRevision() = ok(CreateRevisionResponse(ErrorCode.OK, CreatedRevisionDto(id = "rev-2")))

    /** What an upload of an empty source needs after its draft is created: verification, then commit. */
    private fun FakeHttpClient.enqueueEmptyUpload() {
        enqueueResponse(ok(VerificationDataResponse(code = ErrorCode.OK, verificationCode = "AAAA")))
        enqueueResponse(ok(CommitRevisionResponse(code = ErrorCode.OK)))
    }

    /** "METHOD path" of every request after the getMyFilesRoot bootstrap. */
    private fun FakeHttpClient.requestsAfterBootstrap() =
        jsonRequests.drop(1).map { "${it.method} ${it.url.substringAfter("https://api.example/drive/v2/volumes/$volumeId/")}" }

    /** An existing file "file-1" with active revision "rev-1", as the /links endpoint returns it. */
    private fun existingFileDetails(root: Node, address: ResolvedAddress): LinkDetails {
        val signingKey = address.keys.first()
        val rootPublicKey = root.key!!.toPublicKeyHandle()
        val passphrase = crypto.generatePassphrase()
        val fileKey = crypto.generateKey(passphrase)
        val encryptedPassphrase =
            crypto.encryptAndSignDetachedArmored(passphrase.toByteArray(Charsets.UTF_8), listOf(rootPublicKey), signingKey)
        val contentKeyPacket = crypto.encryptSessionKey(crypto.generateSessionKey(), listOf(fileKey.privateKey.toPublicKeyHandle()))
        return LinkDetails(
            link = LinkDto(
                linkId = "file-1",
                type = NodeType.FILE,
                parentLinkId = rootLinkId,
                name = crypto.encryptAndSignArmored("file.txt".toByteArray(Charsets.UTF_8), listOf(rootPublicKey), signingKey),
                nodeKey = fileKey.armoredKey,
                nodePassphrase = encryptedPassphrase.armoredData,
                nodePassphraseSignature = encryptedPassphrase.armoredSignature,
                signatureEmail = addressEmail,
            ),
            file = FileDto(
                activeRevision = ActiveRevisionDto(revisionId = "rev-1"),
                contentKeyPacket = Base64.getEncoder().encodeToString(contentKeyPacket),
            ),
        )
    }

    private val existingFile = Node(
        volumeId = volumeId, linkId = "file-1", name = "file.txt", type = NodeType.FILE, modifiedTime = 0, parentLinkId = rootLinkId,
    )

    private fun uploadTest(block: suspend (FakeHttpClient, DriveClient, Node, ResolvedAddress) -> Unit) = runTest {
        val (address, bootstrapResponse) = buildRootBootstrap()
        val httpClient = FakeHttpClient()
        httpClient.enqueueResponse(bootstrapResponse)
        val client = newClient(httpClient, address)
        block(httpClient, client, client.getMyFilesRoot(), address)
    }

    @Test
    fun `uploadFile deletes a stale draft on conflict and retries`() = uploadTest { http, client, root, _ ->
        http.enqueueResponse(conflictResponse("draft-1", draftRevisionId = "draft-rev"))
        http.enqueueResponse(deleteResult("draft-1"))
        http.enqueueResponse(createdFile())
        http.enqueueEmptyUpload()

        assertEquals("file-1", client.uploadFile(root, "file.txt", Buffer()).linkId)
        assertEquals(
            listOf(
                "POST files",
                "POST delete_multiple",
                "POST files",
                "GET links/file-1/revisions/rev-1/verification",
                "PUT files/file-1/revisions/rev-1",
            ),
            http.requestsAfterBootstrap(),
        )
    }

    @Test
    fun `uploadFile retries when the stale draft is already gone`() = uploadTest { http, client, root, _ ->
        http.enqueueResponse(conflictResponse("draft-1", draftRevisionId = "draft-rev"))
        http.enqueueResponse(deleteResult("draft-1", ErrorCode.NOT_EXISTS))
        http.enqueueResponse(createdFile())
        http.enqueueEmptyUpload()

        assertEquals("file-1", client.uploadFile(root, "file.txt", Buffer()).linkId)
    }

    @Test
    fun `uploadFile never removes a real file with the same name`() = uploadTest { http, client, root, _ ->
        // A live file, which here also has an unfinished new revision.
        http.enqueueResponse(conflictResponse("live-1", revisionId = "live-rev", draftRevisionId = "draft-rev"))

        val error = assertFailsWith<NodeWithSameNameExistsValidationError> { client.uploadFile(root, "file.txt", Buffer()) }

        assertEquals("live-1", error.existingNodeUid)
        assertEquals("live-rev", error.existingRevisionId)
        assertTrue(error.isUnfinishedUpload)
        assertEquals(listOf("POST files"), http.requestsAfterBootstrap())
    }

    @Test
    fun `uploadFile reports the conflict when the stale draft can't be deleted`() = uploadTest { http, client, root, _ ->
        http.enqueueResponse(conflictResponse("draft-1", draftRevisionId = "draft-rev"))
        http.enqueueResponse(deleteResult("draft-1", ErrorCode.NOT_ENOUGH_PERMISSIONS))

        assertFailsWith<NodeWithSameNameExistsValidationError> { client.uploadFile(root, "file.txt", Buffer()) }
        assertEquals(listOf("POST files", "POST delete_multiple"), http.requestsAfterBootstrap())
    }

    @Test
    fun `uploadRevision deletes a stale draft revision on conflict and retries`() = uploadTest { http, client, root, address ->
        http.enqueueResponse(ok(LoadLinksResponse(ErrorCode.OK, listOf(existingFileDetails(root, address)))))
        http.enqueueResponse(conflictResponse("file-1", revisionId = "rev-1", draftRevisionId = "draft-rev"))
        http.enqueueResponse(FakeJsonResponse(status = 200, body = buildJsonObject { put("Code", ErrorCode.OK) }))
        http.enqueueResponse(createdRevision())
        http.enqueueEmptyUpload()

        client.uploadRevision(existingFile, root, Buffer())

        assertEquals(
            listOf(
                "POST links",
                "POST files/file-1/revisions",
                "DELETE files/file-1/revisions/draft-rev",
                "POST files/file-1/revisions",
                "GET links/file-1/revisions/rev-2/verification",
                "PUT files/file-1/revisions/rev-2",
            ),
            http.requestsAfterBootstrap(),
        )
    }

    @Test
    fun `a failed uploadFile deletes its own draft`() = uploadTest { http, client, root, _ ->
        http.enqueueResponse(createdFile())
        http.enqueueResponse(FakeJsonResponse(status = 422, body = errorBody(ErrorCode.INSUFFICIENT_QUOTA, "Quota exceeded")))
        http.enqueueResponse(deleteResult("file-1"))

        val error = assertFailsWith<ValidationError> { client.uploadFile(root, "file.txt", Buffer()) }

        assertEquals("Quota exceeded", error.message)
        assertEquals("POST delete_multiple", http.requestsAfterBootstrap().last())
    }

    @Test
    fun `a cancelled uploadRevision deletes its own draft revision`() = uploadTest { http, client, root, address ->
        http.enqueueResponse(ok(LoadLinksResponse(ErrorCode.OK, listOf(existingFileDetails(root, address)))))
        http.enqueueResponse(createdRevision())
        http.enqueueThrow(CancellationException("cancelled"))
        http.enqueueResponse(FakeJsonResponse(status = 200, body = buildJsonObject { put("Code", ErrorCode.OK) }))

        assertFailsWith<CancellationException> { client.uploadRevision(existingFile, root, Buffer()) }
        assertEquals("DELETE files/file-1/revisions/rev-2", http.requestsAfterBootstrap().last())
    }

    @Test
    fun `a failed commit leaves the draft alone since the server may have committed it`() = uploadTest { http, client, root, _ ->
        http.enqueueResponse(createdFile())
        http.enqueueResponse(ok(VerificationDataResponse(code = ErrorCode.OK, verificationCode = "AAAA")))
        http.enqueueResponse(FakeJsonResponse(status = 422, body = errorBody(ErrorCode.INVALID_VALUE, "Commit failed")))

        assertFailsWith<ValidationError> { client.uploadFile(root, "file.txt", Buffer()) }
        assertEquals("PUT files/file-1/revisions/rev-1", http.requestsAfterBootstrap().last())
    }
}
