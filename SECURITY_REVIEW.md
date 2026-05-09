# Security Review — purchases-ios (RevenueCat iOS SDK v3.8.0-SNAPSHOT)

**Date:** 2026-05-09  
**Reviewer:** Automated Security Review Agent  
**Scope:** Full codebase at-rest review  

---

## Finding Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 0 |
| Medium | 3 |

---

## Finding 1: Unconditional Logging of PII (Subscriber Attributes)

**Severity:** Medium  
**Location:** `Purchases/SubscriberAttributes/RCSubscriberAttributesManager.m:187`, `Purchases/SubscriberAttributes/RCPurchases+SubscriberAttributes.m:27-29`  
**Verified:** Yes

### Description

The SDK unconditionally logs subscriber attribute dictionaries via `RCLog()`. Unlike `RCDebugLog()` which is gated behind `Purchases.debugLogsEnabled`, `RCLog()` always emits to `NSLog` regardless of configuration. These log statements output the full subscriber attribute dictionary which can include email addresses, phone numbers, display names, push notification tokens, IDFA, and IDFV.

### Impact

User PII (email, phone number, display name, push tokens, advertising identifiers) is written to the iOS system log on every app lifecycle transition (foreground/background). This data may be captured by crash reporting tools, MDM profiles, diagnostic log collectors, or any process that can read the unified logging system. On older iOS versions (pre-10), any app on the device could read syslog.

### Attack Path

1. App developer integrates RevenueCat SDK and sets subscriber attributes (email, phone, display name, push token) via the SDK's public API methods (`setEmail:`, `setPhoneNumber:`, etc.).
2. On every app lifecycle event (foreground/background), `syncSubscriberAttributesIfNeeded` is called automatically.
3. This triggers `unsyncedAttributesByKey` which unconditionally logs: `RCLog(@"unsynced attributes: %@", unsyncedAttributes)`.
4. When attributes are synced, `markAttributesAsSynced:` unconditionally logs: `RCLog(@"marking the following attributes as synced for appUserID: %@: %@", appUserID, syncedAttributes)`.
5. The PII is now in the system log, accessible to MDM, diagnostic tools, Xcode console, or crash reporters that capture log output.

### Evidence

- `Purchases/SubscriberAttributes/RCPurchases+SubscriberAttributes.m:29` — `RCLog(@"unsynced attributes: %@", unsyncedAttributes);`
- `Purchases/SubscriberAttributes/RCSubscriberAttributesManager.m:187` — `RCLog(@"marking the following attributes as synced for appUserID: %@: %@", appUserID, syncedAttributes);`
- `Purchases/Misc/RCLogUtils.m:51-59` — `RCLog` always calls `NSLogv` with no conditional check.
- `Purchases/SubscriberAttributes/RCSpecialSubscriberAttributes.h:10-13` — Confirms attributes include `$email`, `$phoneNumber`, `$displayName`, `$apnsTokens`.

### Remediation

Change `RCLog` calls that output subscriber attribute data to use `RCDebugLog` instead, or redact PII values before logging:

```objc
// Option A: Gate behind debug logging
RCDebugLog(@"marking the following attributes as synced for appUserID: %@: %lu attributes", 
           appUserID, (unsigned long)syncedAttributes.count);

// Option B: Log only keys, not values
RCLog(@"unsynced attribute keys: %@", unsyncedAttributes.allKeys);
```

---

## Finding 2: Sensitive User Data Stored in Plaintext NSUserDefaults

**Severity:** Medium  
**Location:** `Purchases/Caching/RCDeviceCache.m:23-31`, `Purchases/Caching/RCDeviceCache.m:127-132`, `Purchases/Caching/RCDeviceCache.m:286-292`  
**Verified:** Yes

### Description

The SDK stores sensitive user data in `NSUserDefaults` without any encryption. This includes: app user IDs, full purchaser info (serialized JSON containing subscription status, entitlements, purchase history, management URLs), subscriber attributes (email, phone number, display name, push tokens, advertising IDs), and attribution data. The iOS Keychain is available but not used for any data in this SDK.

`NSUserDefaults` stores data as a plaintext plist file in the app's `Library/Preferences` directory. While iOS's app sandbox provides runtime protection, this data is accessible in unencrypted device backups, on jailbroken devices, and through any vulnerability that allows file system access within the app container.

### Impact

An attacker with access to an unencrypted device backup (iTunes/Finder backup without encryption, or forensic tools) or a jailbroken device can read all cached RevenueCat data including user email, phone number, display name, push notification tokens, subscription status, purchase history, and advertising identifiers for all users who have ever logged into the app on that device.

### Attack Path

1. App developer integrates RevenueCat SDK. Users set subscriber attributes (email, phone) via the app.
2. The SDK stores these in `NSUserDefaults` under `com.revenuecat.userdefaults.subscriberAttributes` as a plaintext dictionary grouped by appUserID.
3. Full purchaser info JSON (subscriptions, entitlements, dates) is cached under `com.revenuecat.userdefaults.purchaserInfo.<userID>`.
4. An attacker extracts the device backup (e.g., via iTunes backup without encryption enabled, or physical access to a jailbroken device).
5. The attacker reads the app's preferences plist and extracts all PII and purchase data for every user who has used the app on that device.

### Evidence

- `Purchases/Caching/RCDeviceCache.m:127-132` — `cachePurchaserInfo:forAppUserID:` stores full purchaser info as NSData in UserDefaults.
- `Purchases/Caching/RCDeviceCache.m:290-292` — `storeAttributesForAllUsers:` stores all subscriber attributes for all users in a single UserDefaults key.
- `Purchases/SubscriberAttributes/RCSpecialSubscriberAttributes.h` — Confirms PII attribute keys (`$email`, `$phoneNumber`, `$displayName`, `$apnsTokens`, `$idfa`, `$idfv`).
- No `SecItem`, `kSecClass`, or Keychain imports found anywhere in the SDK source.

### Remediation

Store sensitive subscriber attributes and purchaser info in the iOS Keychain (using `kSecAttrAccessible` = `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` to prevent backup extraction) or encrypt the data before writing to NSUserDefaults:

```objc
// Use Keychain for sensitive attributes
NSDictionary *query = @{
    (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
    (__bridge id)kSecAttrService: @"com.revenuecat.subscriberAttributes",
    (__bridge id)kSecAttrAccount: appUserID,
    (__bridge id)kSecValueData: attributeData,
    (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
};
SecItemAdd((__bridge CFDictionaryRef)query, NULL);
```

---

## Finding 3: Authorization Header Exposed in Debug Logs via Request Description

**Severity:** Medium  
**Location:** `Purchases/Networking/RCHTTPRequest.m:50-57`, `Purchases/Networking/RCHTTPClient.m:151`  
**Verified:** Yes

### Description

The `RCHTTPRequest` class's `-description` method includes the full `headers` dictionary (which contains the `Authorization: Bearer <APIKey>` header) in its string output. When serial requests are queued and the next request starts processing, `RCHTTPClient` logs the request object via `RCDebugLog(@"starting the next request in the queue, %@", nextRequest)`, which invokes `-description` and writes the API key to the system log. Additionally, `RCHTTPClient.m:131` unconditionally logs raw HTTP response bodies when JSON parsing fails via `RCLog`.

### Impact

When debug logging is enabled (commonly recommended in RevenueCat documentation: `Purchases.debugLogsEnabled = true`), the RevenueCat API key appears in the system log. While this is a "public" SDK key with limited server-side permissions, it combined with a known user ID enables querying subscriber data via the RevenueCat API. The unconditional response body logging (`RCLog`) also risks exposing API response content on JSON parse failures.

### Attack Path

1. App developer enables debug logging per RevenueCat documentation (`Purchases.debugLogsEnabled = true`).
2. The SDK makes multiple serial API requests (e.g., during purchase flow: `postReceiptData` + `getSubscriberData`).
3. When a queued request starts, `RCHTTPClient.m:151` logs: `RCDebugLog(@"starting the next request in the queue, %@", nextRequest)`.
4. `RCHTTPRequest.description` outputs `headers={\n    Authorization = "Bearer <APIKey>";\n    ...}`.
5. The API key is now in the system log, accessible to anyone with log access.
6. Separately, if any API response is not valid JSON (e.g., server error page), `RCHTTPClient.m:131` unconditionally logs the full response body via `RCLog`.

### Evidence

- `Purchases/Networking/RCHTTPRequest.m:55` — `[description appendFormat:@"headers=%@\n", self.headers];`
- `Purchases/Networking/RCHTTPClient.m:151` — `RCDebugLog(@"starting the next request in the queue, %@", nextRequest);`
- `Purchases/Networking/RCBackend.m:56-58` — Headers include `Authorization: Bearer <APIKey>`.
- `Purchases/Networking/RCHTTPClient.m:131` — `RCLog(@"Data received: %@", ...)` (unconditional).

### Remediation

1. Remove or redact the `headers` field from `RCHTTPRequest.description`:
```objc
- (NSString *)description {
    NSMutableString *description = [NSMutableString stringWithFormat:@"<%@: ", NSStringFromClass([self class])];
    [description appendFormat:@"httpMethod=%@\n", self.httpMethod];
    [description appendFormat:@"path=%@\n", self.path];
    [description appendString:@">"];
    return description;
}
```

2. Change the response body log from `RCLog` to `RCDebugLog` to gate it behind the debug flag:
```objc
RCDebugLog(@"Data received: %@", [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]);
```
