// SPDX-License-Identifier: MIT

import Foundation
import Security

/// Lists the account names the SDK has stored under its keychain service.
///
/// Names only. Every value under that service is a credential — a refresh
/// token, an in-flight OAuth state — so none is read, let alone displayed. The
/// question this answers is "what is kept, and is it cleared on sign-out",
/// which the names alone settle.
enum KeychainInspector {
    static func accounts(service: String) -> [String] {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecReturnAttributes: true,
            kSecMatchLimit: kSecMatchLimitAll,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
            let items = result as? [[CFString: Any]]
        else { return [] }
        return items.compactMap { $0[kSecAttrAccount] as? String }
    }
}
