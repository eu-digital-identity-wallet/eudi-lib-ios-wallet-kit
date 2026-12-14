//
//  OpenId4VciService+WalletAppCompatibility.swift
//  EudiWalletKit
//

import Foundation
import OpenID4VCI
import MdocDataModel18013
import JOSESwift
import Security
import WalletStorage

extension OpenId4VciService {
	func issuePAR(_ docTypeIdentifier: DocTypeIdentifier, credentialOptions: CredentialOptions?, keyOptions: KeyOptions? = nil, promptMessage: String? = nil) async throws -> WalletStorage.Document? {
		let usedCredentialOptions = try await validateCredentialOptions(docTypeIdentifier: docTypeIdentifier, credentialOptions: credentialOptions)
		let issueReq = try await prepareIssuing(
			id: UUID().uuidString,
			docTypeIdentifier: docTypeIdentifier,
			displayName: nil,
			credentialOptions: usedCredentialOptions,
			keyOptions: keyOptions,
			disablePrompt: false,
			promptMessage: promptMessage
		)

		let (credentialConfigurations, offer) = try await buildCredentialOffer(for: [docTypeIdentifier])
		guard let configuration = credentialConfigurations.first else {
			throw WalletError(description: "Invalid credential configuration for \(docTypeIdentifier.docType ?? docTypeIdentifier.vct ?? "")", code: .unsupportedCredentialConfiguration)
		}

		let issuer = try await getIssuerForWalletAppCompatibility(offer: offer, useDpop: false)
		let parPlaced = try await issuer.prepareAuthorizationRequest(credentialOffer: offer)

		let metadataKey = UUID().uuidString
		Self.cacheCredentialOffer(offer, for: metadataKey)

		let outcome = IssuanceOutcome.pending(
			PendingIssuanceModel(
				pendingReason: .presentation_request_url(parPlaced.authorizationCodeURL.url.absoluteString),
				configuration: configuration,
				metadataKey: metadataKey,
				pckeCodeVerifier: parPlaced.pkceVerifier.codeVerifier,
				pckeCodeVerifierMethod: parPlaced.pkceVerifier.codeVerifierMethod,
				state: parPlaced.state
			)
		)

		return try await finalizeIssuing(
			issueOutcome: outcome,
			docType: docTypeIdentifier.docType,
			format: configuration.format,
			issueReq: issueReq,
			deleteId: nil
		)
	}

	func resumePendingIssuanceDocuments(pendingDoc: WalletStorage.Document, authorizationCode: String, iss: String? = nil, nonce: String?, docTypeIdentifiers: [DocTypeIdentifier], credentialOptions: CredentialOptions, keyOptions: KeyOptions? = nil, promptMessage: String? = nil) async throws -> [WalletStorage.Document] {
		guard pendingDoc.status == .pending else {
			throw WalletError(description: "Invalid document status for pending issuance: \(pendingDoc.status)", code: .issuanceRequestFailed)
		}

		let model = try JSONDecoder().decode(PendingIssuanceModel.self, from: pendingDoc.data)
		guard case .presentation_request_url = model.pendingReason else {
			throw WalletError(description: "Unknown pending reason: \(model.pendingReason)", code: .issuanceRequestFailed)
		}
		if Self.credentialOffer(for: model.metadataKey) == nil, let cachedOffer = Self.anyCachedCredentialOffer() {
			Self.cacheCredentialOffer(cachedOffer, for: model.metadataKey)
		}
		guard let offer = Self.credentialOffer(for: model.metadataKey) else {
			throw WalletError(description: "Pending issuance cannot be completed", code: .issuanceRequestFailed)
		}

		let (credentialIssuerIdentifier, metadata) = try await resolveIssuerMetadata()
		guard let authorizationServer = metadata.authorizationServers?.first else {
			throw WalletError(description: "Invalid authorization server - no authorization server found", code: .authorizationFailed)
		}

		let authServerMetadata = await AuthorizationServerMetadataResolver(
			oidcFetcher: Fetcher<OIDCProviderMetadata>(session: networking),
			oauthFetcher: Fetcher<AuthorizationServerMetadata>(session: networking)
		).resolve(url: authorizationServer)
		let authorizationServerMetadata = try authServerMetadata.get()

		let credentialConfigurations = try docTypeIdentifiers.map {
			try getCredentialConfiguration(
				credentialIssuerIdentifier: credentialIssuerIdentifier.url.absoluteString,
				issuerDisplay: metadata.display,
				credentialsSupported: metadata.credentialsSupported,
				identifier: $0.configurationIdentifier,
				docType: $0.docType,
				vct: $0.vct,
				batchCredentialIssuance: metadata.batchCredentialIssuance,
				dpopSigningAlgValuesSupported: authorizationServerMetadata.dpopSigningAlgValuesSupported?.map(\.name),
				clientAttestationPopSigningAlgValuesSupported: authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported?.map(\.name)
			)
		}

		let uiCulture = self.uiCulture
		let config = self.config
		let networking = self.networking
		let storage = self.storage
		let storageService = self.storageService
		let trustConfig = self.trustConfig
		// Reuse this service's authentication context in the per-document services below, so a
		// batch issuance prompts the user for authentication once rather than once per document.
		let localAuthenticationContext = self.localAuthenticationContext

		let docTypes = credentialConfigurations.map {
			OfferedDocModel(
				credentialConfigurationIdentifier: $0.configurationIdentifier.value,
				docType: $0.docType,
				vct: $0.vct,
				scope: $0.scope ?? "",
				identifier: $0.configurationIdentifier.value,
				displayName: $0.display.getName(uiCulture) ?? $0.docType ?? $0.vct ?? $0.scope ?? "",
				algValuesSupported: $0.credentialSigningAlgValuesSupported,
				claims: $0.claims,
				credentialOptions: credentialOptions,
				keyOptions: keyOptions
			)
		}

		let issuer = try await getIssuerForWalletAppCompatibility(offer: offer, dpopKeyOptions: keyOptions.map { KeyOptions(curve: $0.curve, secureAreaName: $0.secureAreaName) }, dpopNonce: nonce)
		let request = try Self.makeResumeAuthorizationRequest(model: model, authorizePresentationUrl: pendingDoc.authorizePresentationUrl, nonce: nonce, authorizationServerMetadata: offer.authorizationServerMetadata)
		let authorized = try await issuer.authorizeWithAuthorizationCode(
			serverState: request.state,
			request: request,
			authorizationCode: try AuthorizationCode(value: authorizationCode),
			authorizationDetailsInTokenRequest: .doNotInclude,
			grant: try offer.grants ?? .authorizationCode(try Grants.AuthorizationCode(authorizationServer: nil)),
			issuerFromRedirect: iss.flatMap(URL.init(string:))
		)
		let issuerName = offer.credentialIssuerMetadata.display.map(\.displayMetadata).getName(uiCulture) ?? offer.credentialIssuerIdentifier.url.host ?? offer.credentialIssuerIdentifier.url.absoluteString
		let issuerIdentifier = offer.credentialIssuerIdentifier.url.absoluteString
		let issuerLogoUrl = offer.credentialIssuerMetadata.display.map(\.displayMetadata).getLogo(uiCulture)?.uri?.absoluteString
		
		return try await withThrowingTaskGroup(of: WalletStorage.Document.self) { group in
			for (index, docType) in docTypes.enumerated() {
				group.addTask {
					let service = try OpenId4VciService(
						uiCulture: uiCulture,
						config: config,
						networking: networking,
						storage: storage,
						storageService: storageService,
						trustConfig: trustConfig,
						localAuthenticationContext: localAuthenticationContext
					)
					let usedCredentialOptions = try await service.validateCredentialOptions(
						docTypeIdentifier: docType.docTypeIdentifier!,
						credentialOptions: docType.credentialOptions,
						offer: offer
					)
					var issueReq = try await service.prepareIssuing(
						id: UUID().uuidString,
						docTypeIdentifier: docType.docTypeIdentifier!,
						displayName: index > 0 ? nil : docTypes.map(\.displayName).joined(separator: ", "),
						credentialOptions: usedCredentialOptions,
						keyOptions: docType.keyOptions,
						disablePrompt: index > 0,
						promptMessage: promptMessage
					)
					issueReq.keyOptions?.additionalOptions = Data((docType.identifier ?? "").utf8)
					let (bindingKeys, publicKeys) = try await service.initSecurityKeys(credentialConfigurations[index], clientId: issuer.config.client.id, issueReq: &issueReq)
					let outcome = try await service.issueDocumentByOfferUrl(
						issuer: issuer,
						offer: offer,
						authorizedOutcome: .authorized(authorized),
						configuration: credentialConfigurations[index],
						bindingKeys: bindingKeys,
						publicKeys: publicKeys,
						promptMessage: promptMessage
					)

					return try await self.finalizeIssuing(
						issueOutcome: outcome,
						docType: docType.docTypeOrVct,
						format: credentialConfigurations[index].format,
						issueReq: issueReq,
						deleteId: nil,
						issuerName: issuerName,
						issuerIdentifier: issuerIdentifier,
						issuerLogoUrl: issuerLogoUrl
					)
				}
			}

			var documents = [WalletStorage.Document]()
			for try await document in group {
				documents.append(document)
			}
			try? await storage.removePendingOrDeferredDoc(id: pendingDoc.id)
			return documents
		}
	}

	func getCredentialsWithRefreshToken(docTypeIdentifiers: [DocTypeIdentifier], authorized: AuthorizedRequest, issuerDPopConstructorParam: IssuerDPoPConstructorParam, docIds: [String], credentialOptions: CredentialOptions?, keyOptions: KeyOptions? = nil, promptMessage: String? = nil, forceRefreshToken: Bool = false) async throws -> ([WalletStorage.Document], AuthorizedRequest) {
		guard !docTypeIdentifiers.isEmpty else { return ([], authorized) }
		guard docTypeIdentifiers.count == docIds.count else {
			throw WalletError(description: "Refresh token: docTypeIdentifiers (\(docTypeIdentifiers.count)) and docIds (\(docIds.count)) count mismatch", code: .internalError)
		}
		let anchorCredentialOptions = try await validateCredentialOptions(docTypeIdentifier: docTypeIdentifiers[0], credentialOptions: credentialOptions)
		try await prepareIssuing(
			id: UUID().uuidString,
			docTypeIdentifier: docTypeIdentifiers[0],
			displayName: nil,
			credentialOptions: anchorCredentialOptions,
			keyOptions: keyOptions,
			disablePrompt: false,
			promptMessage: promptMessage
		)

		let (credentialIssuerIdentifier, metadata) = try await resolveIssuerMetadata()
		guard let authorizationServer = metadata.authorizationServers?.first else {
			throw WalletError(description: "Invalid issuer metadata", code: .issuerMetadataResolutionFailed)
		}
		let authServerMetadata = await AuthorizationServerMetadataResolver(
			oidcFetcher: Fetcher<OIDCProviderMetadata>(session: networking),
			oauthFetcher: Fetcher<AuthorizationServerMetadata>(session: networking)
		).resolve(url: authorizationServer)
		let authorizationServerMetadata = try authServerMetadata.get()

		let credentialConfigurations = try docTypeIdentifiers.map {
			try getCredentialConfiguration(
				credentialIssuerIdentifier: credentialIssuerIdentifier.url.absoluteString,
				issuerDisplay: metadata.display,
				credentialsSupported: metadata.credentialsSupported,
				identifier: $0.configurationIdentifier,
				docType: $0.docType,
				vct: $0.vct,
				batchCredentialIssuance: metadata.batchCredentialIssuance,
				dpopSigningAlgValuesSupported: authorizationServerMetadata.dpopSigningAlgValuesSupported?.map { $0.name },
				clientAttestationPopSigningAlgValuesSupported: authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported?.map { $0.name }
			)
		}
		let offer = try CredentialOffer(
			credentialIssuerIdentifier: credentialIssuerIdentifier,
			credentialIssuerMetadata: metadata,
			credentialConfigurationIdentifiers: credentialConfigurations.map { $0.configurationIdentifier },
			grants: nil,
			authorizationServerMetadata: authorizationServerMetadata
		)
		let issuer = try await getIssuerForWalletAppCompatibility(offer: offer, dpopKeyOptions: keyOptions.map { KeyOptions(curve: $0.curve, secureAreaName: $0.secureAreaName) })

		// Refresh the access token ONCE for the whole batch. The refresh_token grant keeps the original
		// authorization scope, so the re-minted token can request every configuration in the offer.
		let refreshed: AuthorizedRequest
		do {
			refreshed = try await refreshAuthorization(issuer: issuer, authorized: authorized, configuration: credentialConfigurations[0], forceRefreshToken: forceRefreshToken)
		} catch CredentialIssuanceError.requestFailed(let code, let error, let description) where (400..<500).contains(code) {
			throw RefreshAuthorizationError.reauthorizationRequired(statusCode: code, description: "\(error) \(description ?? "")")
		} catch PostError.requestError(let code, let error) where (400..<500).contains(code) {
			throw RefreshAuthorizationError.reauthorizationRequired(statusCode: code, description: "\(error)")
		}

		var inheritedLifetimes = [AuthorizationLifetime?]()
		for docId in docIds {
			let metadata = try? await storageService.loadDocumentMetadata(id: docId, status: .issued)
			inheritedLifetimes.append(metadata?.storedAuthorizationLifetime)
		}

		let uiCulture = self.uiCulture
		let config = self.config
		let networking = self.networking
		let storage = self.storage
		let storageService = self.storageService
		let trustConfig = self.trustConfig
		// Reuse this service's authentication context in the per-document services below, so a
		// batch issuance prompts the user for authentication once rather than once per document.
		let localAuthenticationContext = self.localAuthenticationContext

		// One request at a time: the requests share the DPoP key, and an issuer that keeps only its
		// latest DPoP nonce rejects a retry that carries the nonce a parallel request has replaced.
		var documents = [WalletStorage.Document]()
		var current = refreshed
		for (index, docTypeIdentifier) in docTypeIdentifiers.enumerated() {
			let configuration = credentialConfigurations[index]
			let service = try OpenId4VciService(
				uiCulture: uiCulture,
				config: config,
				networking: networking,
				storage: storage,
				storageService: storageService,
				trustConfig: trustConfig,
				localAuthenticationContext: localAuthenticationContext
			)
			let usedCredentialOptions = try await service.validateCredentialOptions(
				docTypeIdentifier: docTypeIdentifier,
				credentialOptions: credentialOptions,
				offer: offer
			)
			var issueReq = try await service.prepareIssuing(
				id: UUID().uuidString,
				docTypeIdentifier: docTypeIdentifier,
				displayName: nil,
				credentialOptions: usedCredentialOptions,
				keyOptions: keyOptions,
				disablePrompt: index > 0,
				promptMessage: promptMessage
			)
			issueReq.keyOptions?.additionalOptions = Data(configuration.configurationIdentifier.value.utf8)
			let (bindingKeys, publicKeys) = try await service.initSecurityKeys(configuration, clientId: issuer.config.client.id, issueReq: &issueReq)
			let outcome = try await service.issueDocumentByOfferUrl(
				issuer: issuer,
				offer: offer,
				authorizedOutcome: .authorized(current),
				configuration: configuration,
				bindingKeys: bindingKeys,
				publicKeys: publicKeys,
				promptMessage: promptMessage
			)
			if case .issued(_, _, let authorized, _) = outcome {
				current = authorized
			}
			documents.append(try await service.finalizeIssuing(
				issueOutcome: outcome,
				docType: docTypeIdentifier.docType,
				format: configuration.format,
				issueReq: issueReq,
				deleteId: docIds[index],
				lifetimeSource: .inherited(inheritedLifetimes[index])
			))
		}
		logger.info("Refresh token: re-issued \(documents.count) credential(s) under one refreshed authorization (replaced docIds \(docIds)).")
		return (documents, refreshed)
	}

	static func makeResumeAuthorizationRequest(model: PendingIssuanceModel, authorizePresentationUrl: String?, nonce: String?, authorizationServerMetadata: IdentityAndAccessManagementMetadata) throws -> AuthorizationRequested {
		AuthorizationRequested(
			credentials: [try .init(value: model.configuration.configurationIdentifier.value)],
			authorizationCodeURL: try AuthorizationCodeURL(urlString: authorizePresentationUrl ?? ""),
			pkceVerifier: try PKCEVerifier(codeVerifier: model.pckeCodeVerifier, codeVerifierMethod: model.pckeCodeVerifierMethod),
			state: model.state,
			configurationIds: [model.configuration.configurationIdentifier],
			dpopNonce: nonce.map(Nonce.init(value:)),
			expectedIssuer: authorizationServerMetadata.issuerURL,
			issParameterRequired: authorizationServerMetadata.issParameterSupported
		)
	}

	/// The secure area creates the refresh-token DPoP key's attestation from the authorization server's
	/// DPoP nonce, so a new key is tagged with that nonce. Without one (the refresh path), an existing
	/// key's stored options are reused so the key the refresh token is bound to is kept.
	static func dpopKeyOptions(_ base: KeyOptions?, keyId: String, authorizationServerNonce: String?) async -> KeyOptions? {
		guard var keyOptions = base else { return nil }
		if authorizationServerNonce == nil,
		   let stored = try? await SecureAreaRegistry.shared.get(name: keyOptions.secureAreaName).getKeyBatchInfo(id: keyId).keyOptions {
			return stored
		}
		keyOptions.additionalOptions = try? JSONEncoder().encode(DPoPKeyCreationOptions(authorizationServerNonce: authorizationServerNonce))
		return keyOptions
	}

	private func getIssuerForWalletAppCompatibility(offer: CredentialOffer, useDpop: Bool? = nil, dpopKeyOptions: KeyOptions? = nil, dpopNonce: String? = nil) async throws -> Issuer {
		var dpopConstructor: DPoPConstructorType? = nil
		if useDpop ?? config.requireDpop {
			// Scoped to the credential issuer, matching upstream's `getIssuer`. A DPoP-bound
			// refresh token must be presented with the key it was issued against, and the
			// issuer id is the only identifier that survives a refresh: the refresh path mints
			// a fresh `issueReq.id` and re-saves the document under it, so anything derived
			// from the document id changes underneath the token.
			let privateKeyId = OpenId4VciConfiguration.generatePopKeyId(
				popUsage: .dpop,
				credentialIssuerId: offer.credentialIssuerIdentifier.url.absoluteString
			)
			let popConstructor = try await config.makePoPConstructor(
				popUsage: .dpop,
				privateKeyId: privateKeyId,
				algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported,
				keyOptions: await Self.dpopKeyOptions(dpopKeyOptions ?? config.dpopKeyOptions, keyId: privateKeyId, authorizationServerNonce: dpopNonce),
				context: localAuthenticationContext
			)
			dpopConstructor = await attachKeyAttestation(to: popConstructor)
		}
		let vciConfig = try await config.toOpenId4VCIConfig(
			credentialIssuerId: offer.credentialIssuerIdentifier.url.absoluteString,
			clientAttestationPopSigningAlgValuesSupported: offer.authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported,
			context: localAuthenticationContext
		)
		return try Issuer(
			authorizationServerMetadata: offer.authorizationServerMetadata,
			issuerMetadata: offer.credentialIssuerMetadata,
			config: vciConfig,
			parPoster: Poster(session: networking),
			tokenPoster: Poster(session: networking),
			requesterPoster: Poster(session: networking),
			deferredRequesterPoster: Poster(session: networking),
			notificationPoster: Poster(session: networking),
			challengePoster: Poster(session: networking),
			noncePoster: Poster(session: networking),
			dpopConstructor: dpopConstructor
		)
	}

}
