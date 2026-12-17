/*
Copyright (c) 2026 European Commission

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#if os(iOS)
import Foundation
import IdentityDocumentServices

/// Describes a wallet document for registration with Identity Document Services.
public struct IdentityDocument: Sendable {
    public let id: String
    public let type: String
    public let isSDJWT: Bool
    public let validUntil: Date?

    /// Creates a document description without registering it.
    ///
    /// - Parameters:
    ///   - id: The wallet's stable identifier for this document.
    ///   - type: The mdoc `docType` or SD-JWT VC `vct`.
    ///   - isSDJWT: Whether the document is an SD-JWT VC.
    ///   - validUntil: The registration invalidation date, or `nil` if unknown.
    public init(id: String, type: String, isSDJWT: Bool, validUntil: Date?) {
        self.id = id
        self.type = type
        self.isSDJWT = isSDJWT
        self.validUntil = validUntil
    }

    /// The mdoc types supported for registration.
    public static let mobileDocumentTypes: [String] = ["org.iso.18013.5.1.mDL", "eu.europa.ec.eudi.pid.1",
     "eu.europa.ec.av.1", "org.iso.23220.photoid.1", "org.iso.23220.1.jp.mnc"]

    /// urn:eudi:pid:1: The category for a personal ID card for EU countries.
    /// urn:eudi:pid:de:1: The category for a personal ID card for Germany.
   public static let verifiableCredentialTypes: [String] = ["urn:eudi:pid:1", "urn:eudi:pid:de:1"]

    /// Whether the type is supported for this format. SD-JWT VCs require iOS 27.3 or later.
    ///
    /// This check does not query authorization or check the expiration date.
    public var isSupported: Bool {
        guard isSDJWT else { return Self.mobileDocumentTypes.contains(type) }
        if #available(iOS 27.3, *) { return Self.verifiableCredentialTypes.contains(type) }
        return false
    }

    /// Builds a registration without saving it, or returns `nil` for an unsupported document.
    @available(iOS 26.0, *)
    public var registration: (any IdentityDocumentRegistration)? {
        guard isSupported else { return nil }
        if isSDJWT {
            if #available(iOS 27.3, *) {
                return VerifiableCredentialRegistration(
                    verifiableCredentialTypes: [type],
                    supportedIssuerKeyIdentifiers: [],
                    supportedAuthorityKeyIdentifiers: [],
                    documentIdentifier: id,
                    invalidationDate: validUntil
                )
            }
            return nil
        }

        return MobileDocumentRegistration(
            mobileDocumentType: type,
            supportedAuthorityKeyIdentifiers: [],
            documentIdentifier: id,
            invalidationDate: validUntil
        )
    }
}

extension IdentityDocument {
    private static let registrationGate = RegistrationGate()

    /// Synchronizes system Digital Credentials registrations with the supplied documents. An empty array removes all registrations.
    ///
    /// Syncs and removals in this process run one at a time, including while awaiting the store.
    ///
    /// - Parameter documents: The complete list of documents to register. Unsupported documents are skipped.
    ///   The store removes registrations whose IDs are absent from the supported list.
    /// - Throws: An authorization or registration-store error. A retry reconciles any changes made before the error.
    @available(iOS 26.0, *)
    public static func registerDocuments(_ documents: [IdentityDocument]) async throws {
        try await registrationGate.run {
            try await synchronizeRegistrations(documents)
        }
    }

    @available(iOS 26.0, *)
    private static func synchronizeRegistrations(_ documents: [IdentityDocument]) async throws {
        let requested = documents.compactMap(\.registration)
        let store = IdentityDocumentProviderRegistrationStore()
        let requestedDocumentIds = Set(requested.map(\.documentIdentifier))

        typealias RegistrationError = IdentityDocumentProviderRegistrationStore.RegistrationError
        let storedRegistrations: [any IdentityDocumentRegistration]
        switch await store.status {
        case .authorized:
            storedRegistrations = try await store.registrations
        case .notDetermined:
            // addRegistration presents the initial authorization prompt.
            storedRegistrations = []
        case .notAuthorized:
            guard !requested.isEmpty else { return }
            throw RegistrationError.notAuthorized
        case .notSupported:
            guard !requested.isEmpty else { return }
            throw RegistrationError.notSupported
        @unknown default:
            throw RegistrationError.unknown
        }
        // Remove any stored registrations that are no longer requested.
        for registration in storedRegistrations where !requestedDocumentIds.contains(registration.documentIdentifier) {
            try await store.removeRegistration(forDocumentIdentifier: registration.documentIdentifier)
        }
        // Add any new requested registrations that are not already stored.
        var registeredTypes = Dictionary(uniqueKeysWithValues: storedRegistrations.map {
            ($0.documentIdentifier, Swift.type(of: $0))
        })
        for registration in requested {
            let id = registration.documentIdentifier
            if let existingType = registeredTypes[id], existingType == Swift.type(of: registration) { continue }
            try await store.addRegistration(registration)
            registeredTypes[id] = Swift.type(of: registration)
        }
    }

    /// Removes the system Digital Credentials registration for one document.
    ///
    /// - Parameter id: Registered document identifier, such as `DocSummary.documentId`.
    @available(iOS 26.0, *)
    public func removeDocumentRegistration(id: String) async throws {
        try await Self.registrationGate.run {
            let store = IdentityDocumentProviderRegistrationStore()
            try await store.removeRegistration(forDocumentIdentifier: id)
        }
    }

    /// Removes all system Digital Credentials registrations for the app.
    @available(iOS 26.0, *)
    public func removeDocumentRegistrations() async throws {
        try await Self.registerDocuments([])
    }
}
#endif
