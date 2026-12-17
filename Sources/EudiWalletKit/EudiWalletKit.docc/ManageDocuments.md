#  Manage documents

The EudiWallet class provides a set of methods to work with documents.

### Loading documents

The ``EudiWallet/loadDocuments(status:)`` method returns documents with a specific status from storage.

The following example shows how to retrieve issued documents:

```swift
 public func loadDocuments() async throws {
		let documents = try await wallet.loadDocuments(status: .issued)
	}
```

To load documents of all statuses use the ``EudiWallet/loadAllDocuments()`` method.

```swift
let documents = try await wallet.loadAllDocuments()
```

The ``EudiWallet/loadDocument(id:status:)`` method returns a document with a given id and status. 

The following example shows how to retrieve a document:

```swift
let document = try await wallet.loadDocument(id: documentId, status: .issued)
```


### Storage manager
The read-only property ``storage`` is an instance of a ``StorageManager`` class.
Currently the keychain implementation is used. It provides document management functionality using the iOS KeyChain.

The storage model provides the following models for the supported well-known document types:

|DocType|Model|
|-------|-----|
|eu.europa.ec.eudiw.pid.1|[EuPidModel](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-iso18013-data-model/documentation/mdocdatamodel18013/eupidmodel)|
|org.iso.18013.5.1.mDL|[IsoMdlModel](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-iso18013-data-model/documentation/mdocdatamodel18013/isomdlmodel)|

Since the issued mDoc documents retrieved expose only basic metadata and the raw data, they must be decoded to the corresponding CBOR models. The library provides the ``StorageManager/toClaimsModel(doc:modelFactory:)`` function to decode document raw CBOR data to strongly-typed models conforming to [DocClaimsDecodable](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-iso18013-data-model/documentation/mdocdatamodel18013/DocClaimsDecodable) protocol. 

The loading functions automatically update the ``StorageManager`` members. The decoded issued documents are available in the ``StorageManager/docModels`` property. The deferred and pending documents are available in the ``StorageManager/deferredDocuments`` and ``StorageManager/pendingDocuments`` properties respectively.

For other document types the [GenericMdocModel](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-iso18013-data-model/documentation/mdocdatamodel18013/genericmdocmodel) is provided.


### Registering Digital Credentials on iOS

On iOS 26 or later, use ``IdentityDocument`` to make wallet documents available through Identity Document Services. Pass the stored document ID and expiration date, or `nil` if the date is unknown.

- For an mdoc, pass its `docType` as `type` and set `isSDJWT` to `false`. Supported types are listed in ``IdentityDocument/mobileDocumentTypes``.
- For an SD-JWT VC, pass its `vct` as `type` and set `isSDJWT` to `true`. This requires iOS 27.3 or later and a type listed in ``IdentityDocument/verifiableCredentialTypes``.

Use ``IdentityDocument/isSupported`` to check the document type and format before offering registration. The ``IdentityDocument/registration`` property builds the system registration or returns `nil` for an unsupported document. Neither property requests authorization.

**Pass the complete list to ``IdentityDocument/registerDocuments(_:)`` on every sync.** The method skips unsupported documents and removes registrations whose IDs are missing from the supported list. An empty list or a list containing only unsupported documents clears all registrations when authorized.

```swift
@available(iOS 26.0, *)
func syncRegistrations(licenseID: String, expires: Date?, otherDocuments: [IdentityDocument]) async throws {
    let license = IdentityDocument(
        id: licenseID,
        type: "org.iso.18013.5.1.mDL",
        isSDJWT: false,
        validUntil: expires
    )
    try await IdentityDocument.registerDocuments(otherDocuments + [license])
}
```

The first registration can prompt for authorization. If a sync throws, retry with the complete list after resolving the error. Registrations with the same ID and registration class are skipped, so remove an existing registration before syncing a changed expiration date.

To remove one registration, call `try await license.removeDocumentRegistration(id: license.id)`. To remove all registrations, call `try await license.removeDocumentRegistrations()`. Both operations leave the wallet documents in storage.

### Deleting a document

The ``EudiWallet/deleteDocument(id:status:)`` method that deletes a document with the given id.

The following example shows how to delete a document:

```swift
try await wallet.deleteDocument(id: documentId, status: .issued)
```
To delete all documents you can use ``EudiWallet/deleteAllDocuments()``

### Credential Reuse Policy Mapping

- When ETSI TS 119 472-3 Once-Only reuse method is applied, the oneTimeUse credential policy is used.
- When ETSI TS 119 472-3 Limited-time reuse method is applied, the rotateUse credential policy is used and the batch size is set to 1.
- When ETSI TS 119 472-3 Rotating-Batch reuse method is applied, the rotateUse credential policy is used.


### Refreshing usage counters

The ``EudiWallet/refreshUsageCounters()`` method synchronizes the wallet's cached usage counter values with the actual state on the device.

Usage counters track how many times a document can be presented (for one-time use policies). When a presentation occurs in another application (such as DC-API extension) that shares access to the secure area, the wallet's cached counters may become out of sync. This method refreshes those cached values so that the wallet displays accurate remaining presentation counts.

When a counter value changes, the corresponding document model publishes the change, allowing SwiftUI views to automatically update.

The recommended approach is to refresh usage counters when your app returns to the foreground, ensuring that any presentations that occurred in other apps are reflected in the wallet:

```swift
.onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
    Task { try? await wallet.refreshUsageCounters() }
}
```

