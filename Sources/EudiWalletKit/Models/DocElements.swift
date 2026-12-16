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

import Foundation
import OrderedCollections
import MdocDataModel18013
import MdocDataTransfer18013
import eudi_lib_sdjwt_swift
import struct eudi_lib_sdjwt_swift.ClaimPath

public struct DocPresentInfo: Sendable {
	public let docType: String
	public let secureAreaName: String?
	public let docDataFormat: DocDataFormat
	public let displayName: String?
	public let docClaims: [DocClaim]
	public let typedData: DocTypedData
	var credentialBatchSize: Int?
}

public enum DocElements: Identifiable, Sendable {
	case msoMdoc(MsoMdocElements)
	case sdJwt(SdJwtElements)

	public var id: String {
	 switch self {
	 case .msoMdoc(let element): return element.id
	 case .sdJwt(let element): return element.id
	 }
	}

	public var msoMdoc: MsoMdocElements? {
		if case .msoMdoc(let mdoc) = self { return mdoc } else { return nil }
	}
	public var sdJwt: SdJwtElements? {
		if case .sdJwt(let sd) = self { return sd } else { return nil }
	}

	public var isMsoMdoc: Bool {
		if case .msoMdoc(_) = self { return true } else { return false }
	}
	public var isSdJwt: Bool {
		if case .sdJwt(_) = self { return true } else { return false }
	}
	public var docTypeOrVct: String {
		switch self {
		case .msoMdoc(let mdoc): return mdoc.docType
		case .sdJwt(let sdJwt): return sdJwt.vct
		}
	}
	public var isValid: Bool {
		switch self {
		case .msoMdoc(let mdoc): return mdoc.isValid
		case .sdJwt(let sdJwt): return sdJwt.isValid
		}
	}
	public var docId: String {
		switch self {
		case .msoMdoc(let mdoc): return mdoc.docId
		case .sdJwt(let sdJwt): return sdJwt.docId
		}
	}
	public var selectedItemsDictionary: [String: [RequestItem]] {
		switch self {
		case .msoMdoc(let mdoc): return mdoc.selectedItemsDictionary
		case .sdJwt(let sdJwt): return sdJwt.selectedItemsDictionary
		}
	}

	/// Paths of the claims the user deselected. An mdoc path starts with the namespace.
	var deselectedPaths: Set<[String]> {
		Set(selectableElements.filter { !$0.isSelected() }.map(\.path))
	}

	func deselect(_ paths: Set<[String]>) {
		for element in selectableElements where paths.contains(element.path) { element.deselect() }
	}

	private var selectableElements: [(path: [String], isSelected: () -> Bool, deselect: () -> Void)] {
		switch self {
		case .msoMdoc(let mdoc):
			return mdoc.nameSpacedElements.flatMap { ns in
				ns.elements.map { e in ([ns.nameSpace, e.elementIdentifier], { e.isSelected }, { e.isSelected = false }) }
			}
		case .sdJwt(let sdJwt):
			func flatten(_ elements: [SdJwtElement]) -> [SdJwtElement] { elements.flatMap { [$0] + flatten($0.nestedElements ?? []) } }
			return flatten(sdJwt.sdJwtElements).map { e in (e.elementPath, { e.isSelected }, { e.isSelected = false }) }
		}
	}
}

/// Element collection for mso-mdoc document
/// Used for disclosure of mdoc elements
public final class MsoMdocElements: Identifiable, @unchecked Sendable {
	public init(docId: String, docType: String, displayName: String? = nil, isValid: Bool = true, nameSpacedElements: [NameSpacedElements]) {
		self.docId = docId
		self.docType = docType
		self.displayName = displayName
		self.isValid = isValid
		self.nameSpacedElements = nameSpacedElements
	}

	public var id: String { docId }
	/// Document identifier
	public var docId: String
	/// Document type
	public let docType: String
	/// Display name of the document
	public let displayName: String?
	/// Indicates whether the document is enabled (false if requested but not available)
	public var isValid: Bool = true
	/// Collection of elements grouped by namespace
	public var nameSpacedElements: [NameSpacedElements]
	/// Dictionary of selected items grouped by namespace
	public var selectedItemsDictionary: [String: [RequestItem]] {
		Dictionary(grouping: nameSpacedElements, by: \.nameSpace).filter { $1.first!.elements.count > 0}.mapValues {ne in ne.first!.elements.filter(\.isValidAndSelected).map(\.requestItem)}
	}
}

public final class SdJwtElements: Identifiable, @unchecked Sendable {
	public init(docId: String, vct: String, displayName: String? = nil, isValid: Bool = true, sdJwtElements: [SdJwtElement]) {
		self.docId = docId
		self.vct = vct
		self.displayName = displayName
		self.isValid = isValid
		self.sdJwtElements = sdJwtElements
	}

	public var id: String { docId }
	public var docId: String
	public let vct: String
	public let displayName: String?
	public var isValid: Bool = true
	public var sdJwtElements: [SdJwtElement]

	public var selectedItemsDictionary: [String: [RequestItem]] {
		["": sdJwtElements.filter(\.isValidAndSelected).flatMap(\.selectedRequestItems)]
	}
}

extension IssuerSigned {
	public func extractMsoMdocElements(docId: String, docType: String, displayName: String?, docClaims: [DocClaim], itemsRequested: [NameSpace: [RequestItem]]) -> MsoMdocElements {
		// A request without items asks for no selectively disclosable claims (OpenID4VP 1.0 section 6.4.1).
		return MsoMdocElements(docId: docId, docType: docType, displayName: displayName, nameSpacedElements: itemsRequested.compactMap { ns, requestItems in
			extractNameSpacedElements(docType: docType, ns: ns, docClaims: docClaims, requestItems: requestItems)
		})
	}

	public func extractNameSpacedElements(docType: String, ns: String, docClaims: [DocClaim], requestItems: [RequestItem]) -> NameSpacedElements? {
		guard let issuedItems = issuerNameSpaces?[ns] else { return nil }
		let mandatoryElementKeys = MsoMdocElements.getMandatoryElementKeys(docType: docType, ns: ns)
		let isMandatory: (RequestItem) -> Bool = { if let o = $0.isOptional { !o } else { mandatoryElementKeys.contains($0.rootIdentifier) } }
		return NameSpacedElements(nameSpace: ns, elements: requestItems.map { $0.extractMsoMdocElement(ns: ns, nsItems: issuedItems, docClaims: docClaims, isMandatory: isMandatory($0)) })
	}
}

extension SignedSDJWT {
	public func extractSdJwtElements(docId: String, vct: String, displayName: String?, docClaims: [DocClaim], itemsRequested: [NameSpace: [RequestItem]]) -> SdJwtElements? {
		guard let allPathsDict = (try? recreateClaims())?.disclosuresPerClaimPath else { return nil }
		let allPaths = OrderedSet(allPathsDict.keys).union(docClaims.flatMap(\.claimPaths))
		let isMandatory: (RequestItem) -> Bool = { if let o = $0.isOptional { !o } else { false } }
		let itemsReq = itemsRequested[""] ?? []
		let sdJwtArray = Self.buildSdJwtElementTree(itemsReq: itemsReq, allPaths: allPaths, docClaims: docClaims, isMandatory: isMandatory, parentPath: [], disclosuresPerClaimPath: allPathsDict)
		return SdJwtElements(docId: docId, vct: vct, displayName: displayName, sdJwtElements: sdJwtArray)
	}

	static func buildSdJwtElementTree(itemsReq: [RequestItem], allPaths: OrderedSet<ClaimPath>, docClaims: [DocClaim], isMandatory: (RequestItem) -> Bool, parentPath: [String], disclosuresPerClaimPath: [ClaimPath: [Disclosure]]? = nil) -> [SdJwtElement] {
		// Each path includes its ancestor disclosures. Selecting a container does not
		// select the additional disclosures needed by its children.
		func disclosures(for items: [RequestItem]) -> Set<Disclosure> {
			Set(items.flatMap { item in
				disclosuresPerClaimPath?.filter { path, _ in
					path.value.count == item.claimPath.value.count && item.claimPath.contains2(path)
				}.values.flatMap { $0 } ?? []
			}.filter { !$0.isEmpty })
		}
		let selectedDisclosures = disclosures(for: itemsReq)
		let depth = parentPath.count + 1
		// Group request items by the element at current depth
		var groupedByCurrentLevel = OrderedDictionary<String, [RequestItem]>()
		for reqItem in itemsReq {
			guard reqItem.elementPath.count >= depth else { continue }
			let key = reqItem.elementPath[depth - 1]
			if groupedByCurrentLevel[key] == nil { groupedByCurrentLevel[key] = [] }
			groupedByCurrentLevel[key]!.append(reqItem)
		}
		var sdJwtArray = [SdJwtElement]()
		for (key, requests) in groupedByCurrentLevel {
			let currentPath = parentPath + [key]
			let storedClaim = requests[0].findDocClaimByPath(docClaims: docClaims, requestPath: currentPath)
			var groupItems = requests
			if let storedClaim, case .array = storedClaim.dataValue,
			   let wildcard = requests.first(where: { $0.elementPath == currentPath + [""] }) {
				// A terminal wildcard is one selectable row for the entire array.
				let visibleClaim = disclosuresPerClaimPath.map {
					Self.filterDisplayedClaim(storedClaim, disclosuresPerClaimPath: $0, selectedDisclosures: disclosures(for: [wildcard]))
				} ?? storedClaim
				let claim = Self.replacingDisplayedChildren(of: visibleClaim, with: visibleClaim.children ?? [], flattenedArrayPath: wildcard.elementPath)
				sdJwtArray.append(wildcard.extractSdJwtElement(
					allPaths: allPaths, docClaim: claim, isMandatory: isMandatory(wildcard),
					overridePath: wildcard.elementPath, nestedElements: nil
				))
				groupItems.removeAll { $0.elementPath == wildcard.elementPath }
			}
			// Prefer the request item that matches exactly this level for element metadata.
			guard let exactItem = groupItems.first(where: { $0.elementPath.count == depth }) ?? groupItems.first else { continue }
			let deeperItems = groupItems.filter { $0.elementPath.count > depth }
			let docClaim = storedClaim.map { claim in
				guard let disclosuresPerClaimPath else { return claim }
				return Self.filterDisplayedClaim(claim, disclosuresPerClaimPath: disclosuresPerClaimPath, selectedDisclosures: selectedDisclosures)
			}
			var nestedElements: [SdJwtElement]?
			var filteredDocClaim = docClaim
			if !deeperItems.isEmpty {
				let nestedDocClaims = docClaim?.children ?? docClaims
				nestedElements = Self.buildSdJwtElementTree(itemsReq: deeperItems, allPaths: allPaths, docClaims: nestedDocClaims, isMandatory: isMandatory, parentPath: currentPath, disclosuresPerClaimPath: disclosuresPerClaimPath)
				// Filter docClaim children to only include those matching nested elements
				if disclosuresPerClaimPath == nil, let docClaim, let children = docClaim.children, let nested = nestedElements {
					let nestedNames = Set(nested.map { $0.elementPath.last! })
					filteredDocClaim = Self.replacingDisplayedChildren(of: docClaim, with: children.filter { nestedNames.contains($0.name) })
				}
			}
			let element = exactItem.extractSdJwtElement(allPaths: allPaths, docClaim: filteredDocClaim, isMandatory: isMandatory(exactItem), overridePath: currentPath, nestedElements: nestedElements)
			if !sdJwtArray.contains(element) { sdJwtArray.append(element) }
		}
		return sdJwtArray
	}

	private static func filterDisplayedClaim(_ claim: DocClaim, disclosuresPerClaimPath: [ClaimPath: [Disclosure]], selectedDisclosures: Set<Disclosure>) -> DocClaim {
		guard let children = claim.children else { return claim }
		let visibleChildren = children.compactMap { child -> DocClaim? in
			let required = disclosuresPerClaimPath.first { path, _ in
				path.value.map(\.claimName) == child.path
			}?.value ?? []
			guard required.filter({ !$0.isEmpty }).allSatisfy({ selectedDisclosures.contains($0) }) else { return nil }
			return filterDisplayedClaim(child, disclosuresPerClaimPath: disclosuresPerClaimPath, selectedDisclosures: selectedDisclosures)
		}
		return replacingDisplayedChildren(of: claim, with: visibleChildren)
	}

	private static func replacingDisplayedChildren(
		of claim: DocClaim, with children: [DocClaim], flattenedArrayPath: [String]? = nil
	) -> DocClaim {
		let summary: String
		switch claim.dataValue {
		case .dictionary:
			summary = "{\(children.map { "\($0.name): \($0.stringValue)" }.joined(separator: ","))}"
		case .array:
			summary = flattenedArrayPath == nil ? "" : children.map(\.displayString).joined(separator: ",")
		default:
			summary = claim.stringValue
		}
		var result = DocClaim(name: claim.name, path: flattenedArrayPath ?? claim.path, displayName: claim.displayName, dataValue: claim.dataValue, stringValue: summary, isOptional: claim.isOptional, order: claim.order, namespace: claim.namespace, children: flattenedArrayPath == nil ? children : nil)
		result.style = claim.style
		return result
	}

}

extension eudi_lib_sdjwt_swift.ClaimPathElement {
	public var claimName: String {
		if case .claim(let name) = self { name } else if case .arrayElement(let index) = self { String(index) } else { "" }
	}
}

extension RequestItem {

	public var claimPath: ClaimPath {
		ClaimPath(elementPath.map { if let index = Int($0) { ClaimPathElement.arrayElement(index: index) } else if $0.isEmpty { ClaimPathElement.allArrayElements } else { ClaimPathElement.claim(name: $0) } })
	}

	public func extractMsoMdocElement(ns: String, nsItems: [IssuerSignedItem], docClaims: [DocClaim], isMandatory: Bool) -> MsoMdocElement {
		let issuedElement = nsItems.first { $0.elementIdentifier == rootIdentifier }
		let stringValue = issuedElement?.displayString
		let docClaim = docClaims.first { $0.namespace == ns && $0.name == rootIdentifier }
		return MsoMdocElement(elementIdentifier: elementIdentifier, isOptional: !isMandatory, intentToRetain: intentToRetain ?? false, stringValue: stringValue, docClaim: docClaim, isValid: issuedElement != nil)
	}

	public func extractSdJwtElement(allPaths: OrderedSet<ClaimPath>, docClaims: [DocClaim], isMandatory: Bool, bRootOnly: Bool) -> SdJwtElement {
		let requestPath = bRootOnly ? [rootIdentifier] : elementPath
		let docClaim: DocClaim? = findDocClaimByPath(docClaims: docClaims, requestPath: requestPath)
		return extractSdJwtElement(allPaths: allPaths, docClaim: docClaim, isMandatory: isMandatory, overridePath: requestPath, nestedElements: nil)
	}

	public func extractSdJwtElement(allPaths: OrderedSet<ClaimPath>, docClaim: DocClaim?, isMandatory: Bool, overridePath: [String], nestedElements: [SdJwtElement]?) -> SdJwtElement {
		// find path that the request item contains it
		let requestClaimPath = claimPath
		let query = allPaths.first { path in path == requestClaimPath } ?? allPaths.first { path in requestClaimPath.contains2(path) }
		let isValid = query != nil
		let stringValue: String? = docClaim?.stringValue
		return SdJwtElement(elementPath: overridePath, isOptional: !isMandatory, intentToRetain: intentToRetain ?? false, stringValue: stringValue, docClaim: docClaim, isValid: isValid, nestedElements: nestedElements)
	}

	public func findDocClaimByPath(docClaims: [DocClaim], requestPath: [String]) -> DocClaim? {
		var res: DocClaim? = docClaims.first { $0.path == requestPath }
		if res != nil { return res }
		var docClaimsArray: [DocClaim]? = docClaims
		for i in requestPath.indices {
			guard docClaimsArray != nil else { return nil }
			guard let c = RequestItem.findDocClaimByName(docClaimsArray!, name: requestPath[i]) else { return nil }
			res = c; docClaimsArray = c.children
		}
		return res
	}

	static func findDocClaimByName(_ docClaims: [DocClaim], name: String) -> DocClaim? {
		docClaims.first { $0.name == name }
	}
}

extension MsoMdocElements {

	static func getMandatoryElementKeys(docType: String, ns: String) -> [String] {
		switch (docType, ns) {
		case (IsoMdlModel.isoDocType, IsoMdlModel.isoNamespace):
			return IsoMdlModel.isoMandatoryElementKeys
		case (EuPidModel.euPidDocType, "eu.europa.ec.eudi.pid.1"):
			return EuPidModel.pidMandatoryElementKeys
		default:
			return []
		}
	}
}

extension Array where Element == DocElements {
	public var items: RequestItems { Dictionary(grouping: self, by: \.docId).mapValues { $0.first!.selectedItemsDictionary } }
}

extension ClaimPath {
 	/// True when `that` is this path or a path below it. A longer path never contains a shorter path.
 	public func contains2(_ that: ClaimPath) -> Bool { self.value.count <= that.value.count && zip(self.value, that.value).allSatisfy { (selfElement, thatElement) in selfElement.contains(thatElement) } }
}

public final class NameSpacedElements: Identifiable, @unchecked Sendable {
	public init(nameSpace: String, elements: [MsoMdocElement]) {
		self.nameSpace = nameSpace
		self.elements = elements
	}
	public var id: String { nameSpace }
	public let nameSpace: String
	public var elements: [MsoMdocElement]
}

public final class MsoMdocElement: Identifiable, ObservableObject, @unchecked Sendable {
	public init(elementIdentifier: String, isOptional: Bool, intentToRetain: Bool = false, stringValue: String?, docClaim: DocClaim?, isValid: Bool, isSelected: Bool = true) {
		self.elementIdentifier = elementIdentifier
		self.isOptional = isOptional
		self.intentToRetain = intentToRetain
		self.stringValue = stringValue
		self.docClaim = docClaim
		self.isValid = isValid
		self.isSelected = isSelected
	}

	public var id: String { elementIdentifier }
	/// path to locate the element
	public let elementIdentifier: String
	public let isOptional: Bool
	public var intentToRetain: Bool = false
	public let stringValue: String?
	public let docClaim: DocClaim?
	@Published public var isValid: Bool
	@Published public var isSelected = true
	public var isValidAndSelected: Bool { isValid && isSelected }

	public var requestItem: RequestItem {
		RequestItem(elementPath: [elementIdentifier], intentToRetain: intentToRetain, isOptional: isOptional)
	}
}

public final class SdJwtElement: Identifiable, ObservableObject, @unchecked Sendable, Hashable {
	public init(elementPath: [String], isOptional: Bool, intentToRetain: Bool = false, stringValue: String?, docClaim: DocClaim?, isValid: Bool, isSelected: Bool = true, nestedElements: [SdJwtElement]? = nil) {
		self.elementPath = elementPath
		self.isOptional = isOptional
		self.intentToRetain = intentToRetain
		self.stringValue = stringValue
		self.docClaim = docClaim
		self.isValid = isValid
		self.isSelected = isSelected
		self.nestedElements = nestedElements
	}

	public var id: String { elementPath.joined(separator: ".") }
	/// path to locate the element
	public let elementPath: [String]
	public let isOptional: Bool
	public let intentToRetain: Bool
	public let stringValue: String?
	public let docClaim: DocClaim?
	@Published public var isValid: Bool
	@Published public var isSelected = true
	public var isValidAndSelected: Bool { isValid && isSelected }
	public var nestedElements: [SdJwtElement]?

	public var requestItem: RequestItem {
		RequestItem(elementPath: elementPath, intentToRetain: intentToRetain, isOptional: isOptional)
	}
	public var selectedRequestItems: [RequestItem] {
		[requestItem] + (nestedElements?.filter(\.isValidAndSelected).flatMap(\.selectedRequestItems) ?? [])
	}

	public static func == (lhs: SdJwtElement, rhs: SdJwtElement) -> Bool { lhs.elementPath == rhs.elementPath }

	public func hash(into hasher: inout Hasher) {
		hasher.combine(id.hashValue)
	}
}


