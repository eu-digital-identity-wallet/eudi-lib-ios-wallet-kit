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

#if openid4vci
import Testing

/// These suites share process-wide metadata caches. Serialize them together so
/// one suite cannot invalidate another suite's cache-hit or request-count checks.
/// Task groups inside the concurrency tests still exercise parallel cache access.
@Suite("OpenID4VCI shared metadata caches", .serialized)
struct MetadataCacheTests {
    @Suite struct AuthorizationServerMetadataCacheTests {}
    @Suite("Issuer of a deferred credential request") struct DeferredIssuerMetadataTests {}
    @Suite struct MetadataCacheConcurrencyTests {}
    @Suite("Reissuance of a stored document") struct ReissueDocumentTests {}
    @Suite("OpenID4VCI service utility coverage") struct VciServiceUtilityCoverageTests {}
}
#endif
