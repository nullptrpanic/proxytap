#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <SystemExtensions/SystemExtensions.h>
#import <NetworkExtension/NetworkExtension.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#import "TransparentBridge.h"

static NSString *const kExtensionBundleID = @"com.nullptrpanic.proxytap.extension";
static NSString *const kManagerDescription = @"ProxyTap Transparent Proxy";
static NSString *const kConfigJsonKey = @"config_json";

enum {
    PT_EXT_STATE_UNKNOWN = 0,
    PT_EXT_STATE_NOT_INSTALLED = 1,
    PT_EXT_STATE_NEEDS_APPROVAL = 2,
    PT_EXT_STATE_ENABLED_STALE = 3,
    PT_EXT_STATE_ENABLED_MATCHING = 4,
};

static dispatch_queue_t pt_bridge_queue(void) {
    static dispatch_queue_t queue = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        queue = dispatch_queue_create("com.nullptrpanic.proxytap.transparent.bridge", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

static _Atomic BOOL gNeedsApproval = NO;
static _Atomic BOOL gExtensionActivatedThisRun = NO;

static BOOL pt_wait_for_disconnect(NEVPNConnection *conn, double timeoutSeconds) {
    if (!conn || conn.status == NEVPNStatusDisconnected || conn.status == NEVPNStatusInvalid) {
        return YES;
    }
    dispatch_semaphore_t stopSem = dispatch_semaphore_create(0);
    id observer = [[NSNotificationCenter defaultCenter]
        addObserverForName:NEVPNStatusDidChangeNotification
                    object:conn
                     queue:nil
                usingBlock:^(NSNotification * _Nonnull note) {
        (void)note;
        if (conn.status == NEVPNStatusDisconnected || conn.status == NEVPNStatusInvalid) {
            dispatch_semaphore_signal(stopSem);
        }
    }];
    if (conn.status != NEVPNStatusDisconnected && conn.status != NEVPNStatusInvalid) {
        (void)dispatch_semaphore_wait(stopSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * NSEC_PER_SEC)));
    }
    [[NSNotificationCenter defaultCenter] removeObserver:observer];
    return (conn.status == NEVPNStatusDisconnected || conn.status == NEVPNStatusInvalid);
}

static void pt_bundled_extension_versions(NSString **outBundleVersion, NSString **outShortVersion) {
    NSString *appPath = [[NSBundle mainBundle] bundlePath];
    if (appPath.length == 0) {
        return;
    }
    NSString *plistPath = [appPath stringByAppendingPathComponent:
        @"Contents/Library/SystemExtensions/com.nullptrpanic.proxytap.extension.systemextension/Contents/Info.plist"];
    NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (![dict isKindOfClass:[NSDictionary class]]) {
        return;
    }
    if (outBundleVersion && [dict[@"CFBundleVersion"] isKindOfClass:[NSString class]]) {
        *outBundleVersion = dict[@"CFBundleVersion"];
    }
    if (outShortVersion && [dict[@"CFBundleShortVersionString"] isKindOfClass:[NSString class]]) {
        *outShortVersion = dict[@"CFBundleShortVersionString"];
    }
}

static BOOL pt_ext_state_is_enabled(int32_t state) {
    return (state == PT_EXT_STATE_ENABLED_MATCHING || state == PT_EXT_STATE_ENABLED_STALE);
}

static NSString * _Nullable pt_format_nserror(NSError * _Nullable error) {
    if (!error) {
        return nil;
    }
    NSString *desc = error.localizedDescription.length > 0 ? error.localizedDescription : nil;
    NSError *underlying = error.userInfo[NSUnderlyingErrorKey];
    if (desc && underlying && underlying.localizedDescription.length > 0) {
        return [NSString stringWithFormat:@"%@ (%@ Code=%ld: %@)",
                desc,
                error.domain ?: @"Error",
                (long)error.code,
                underlying.localizedDescription];
    }
    if (desc) {
        return [NSString stringWithFormat:@"%@ (%@ Code=%ld)",
                desc,
                error.domain ?: @"Error",
                (long)error.code];
    }
    return [NSString stringWithFormat:@"%@ Code=%ld",
            error.domain ?: @"Error",
            (long)error.code];
}

static void pt_set_error(char **out_error, NSString * _Nullable message) {
    if (out_error == NULL || message == nil || message.length == 0) {
        return;
    }
    const char *utf8 = message.UTF8String;
    if (utf8 != NULL && utf8[0] != '\0') {
        *out_error = strdup(utf8);
    }
}

static BOOL pt_is_in_applications(void) {
    NSString *bundlePath = [[[NSBundle mainBundle] bundlePath] stringByStandardizingPath];
    if (bundlePath.length == 0) {
        return NO;
    }
    return [bundlePath hasPrefix:@"/Applications/"];
}

static NETransparentProxyManager *pt_find_manager(NSArray<NETransparentProxyManager *> *managers) {
    for (NETransparentProxyManager *mgr in managers) {
        if ([mgr.protocolConfiguration isKindOfClass:[NETunnelProviderProtocol class]]) {
            NETunnelProviderProtocol *proto = (NETunnelProviderProtocol *)mgr.protocolConfiguration;
            if ([proto.providerBundleIdentifier isEqualToString:kExtensionBundleID]) {
                return mgr;
            }
        }
    }
    return nil;
}

static NETransparentProxyManager *pt_load_manager_sync(double timeoutSeconds,
                                                       int32_t *outErrCode,
                                                       NSError **outErr) {
    if (outErrCode) {
        *outErrCode = PT_STATUS_OK;
    }
    if (outErr) {
        *outErr = nil;
    }
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NETransparentProxyManager *found = nil;
    __block NSError *loadErr = nil;

    [NETransparentProxyManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETransparentProxyManager *> *managers, NSError *error) {
        loadErr = error;
        if (!error && managers) {
            found = pt_find_manager(managers);
        }
        dispatch_semaphore_signal(sem);
    }];

    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * NSEC_PER_SEC));
    if (dispatch_semaphore_wait(sem, deadline) != 0) {
        if (outErrCode) {
            *outErrCode = PT_ERR_LOAD_CONFIG_TIMEOUT;
        }
        return nil;
    }
    if (loadErr) {
        if (outErrCode) {
            *outErrCode = PT_ERR_LOAD_CONFIG_FAILED;
        }
        if (outErr) {
            *outErr = loadErr;
        }
        return nil;
    }
    return found;
}

static NSError * _Nullable pt_fetch_last_disconnect_error(NEVPNConnection *conn, double timeoutSeconds) {
    if (@available(macOS 13.0, *)) {
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSError *lastErr = nil;
        [conn fetchLastDisconnectErrorWithCompletionHandler:^(NSError * _Nullable error) {
            lastErr = error;
            dispatch_semaphore_signal(sem);
        }];
        dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * NSEC_PER_SEC));
        if (dispatch_semaphore_wait(sem, deadline) == 0) {
            return lastErr;
        }
    }
    return nil;
}

// Retain active OSSystemExtensionRequest delegates until their terminal callback arrives
// (`didFinishWithResult:`, `didFailWithError:`, or `foundProperties:`), because
// `OSSystemExtensionRequest.delegate` is weak and user approval can take minutes.
static NSMutableSet<id> *pt_active_delegates(void) {
    static NSMutableSet<id> *set = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        set = [NSMutableSet set];
    });
    return set;
}

@interface PTExtensionActivationDelegate : NSObject <OSSystemExtensionRequestDelegate>
@property (nonatomic, strong) dispatch_semaphore_t semaphore;
@property (nonatomic, assign) int32_t resultCode;
@property (nonatomic, copy, nullable) NSString *errorMessage;
@property (nonatomic, assign) BOOL signaled;
@end

@implementation PTExtensionActivationDelegate

- (void)releaseSelfFromActiveSet {
    @synchronized (pt_active_delegates()) {
        [pt_active_delegates() removeObject:self];
    }
}

- (void)signalOnceWithCode:(int32_t)code error:(nullable NSString *)message {
    @synchronized (self) {
        if (self.signaled) {
            return;
        }
        self.signaled = YES;
        self.resultCode = code;
        self.errorMessage = message;
        dispatch_semaphore_signal(self.semaphore);
    }
}

- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
                  actionForReplacingExtension:(OSSystemExtensionProperties *)existing
                                withExtension:(OSSystemExtensionProperties *)ext {
    (void)request;
    (void)existing;
    (void)ext;
    return OSSystemExtensionReplacementActionReplace;
}

- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
    (void)request;
    atomic_store(&gNeedsApproval, YES);
    // Stay retained in `pt_active_delegates()` so `didFinishWithResult:` still delivers
    // once the user approves the extension in System Settings.
    [self signalOnceWithCode:PT_STATUS_NEEDS_APPROVAL error:nil];
}

- (void)request:(OSSystemExtensionRequest *)request
didFinishWithResult:(OSSystemExtensionRequestResult)result {
    (void)request;
    if (result == OSSystemExtensionRequestCompleted) {
        atomic_store(&gNeedsApproval, NO);
        [self signalOnceWithCode:PT_STATUS_OK error:nil];
    } else {
        atomic_store(&gNeedsApproval, YES);
        [self signalOnceWithCode:PT_STATUS_NEEDS_APPROVAL error:nil];
    }
    [self releaseSelfFromActiveSet];
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    (void)request;
    NSString *desc = pt_format_nserror(error);
    [self signalOnceWithCode:PT_ERR_ACTIVATE_FAILED error:desc];
    [self releaseSelfFromActiveSet];
}

@end

@interface PTExtensionPropertiesDelegate : NSObject <OSSystemExtensionRequestDelegate>
@property (nonatomic, strong) dispatch_semaphore_t semaphore;
@property (nonatomic, assign) int32_t extState;
@property (nonatomic, assign) BOOL signaled;
@end

@implementation PTExtensionPropertiesDelegate

- (void)finishWithState:(int32_t)state {
    @synchronized (self) {
        if (self.signaled) {
            return;
        }
        self.signaled = YES;
        self.extState = state;
        dispatch_semaphore_signal(self.semaphore);
    }
    @synchronized (pt_active_delegates()) {
        [pt_active_delegates() removeObject:self];
    }
}

- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
                  actionForReplacingExtension:(OSSystemExtensionProperties *)existing
                                withExtension:(OSSystemExtensionProperties *)ext {
    (void)request;
    (void)existing;
    (void)ext;
    return OSSystemExtensionReplacementActionReplace;
}

- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
    (void)request;
}

- (void)request:(OSSystemExtensionRequest *)request
didFinishWithResult:(OSSystemExtensionRequestResult)result {
    (void)request;
    (void)result;
    [self finishWithState:PT_EXT_STATE_UNKNOWN];
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    (void)request;
    (void)error;
    [self finishWithState:PT_EXT_STATE_UNKNOWN];
}

- (void)request:(OSSystemExtensionRequest *)request
foundProperties:(NSArray<OSSystemExtensionProperties *> *)properties API_AVAILABLE(macos(12.0)) {
    (void)request;
    NSString *expectedVer = nil;
    NSString *expectedShort = nil;
    pt_bundled_extension_versions(&expectedVer, &expectedShort);

    BOOL anyEnabled = NO;
    BOOL anyEnabledMatchingVersion = NO;
    BOOL anyDisabledOrAwaiting = NO;
    for (OSSystemExtensionProperties *prop in properties) {
        if (prop.isUninstalling) {
            continue;
        }
        if (prop.isEnabled) {
            anyEnabled = YES;
            BOOL verMatch = (expectedVer.length > 0 &&
                             [prop.bundleVersion isEqualToString:expectedVer] &&
                             (expectedShort.length == 0 ||
                              [prop.bundleShortVersion isEqualToString:expectedShort]));
            if (verMatch) {
                anyEnabledMatchingVersion = YES;
            }
        } else {
            // Covers BOTH `isAwaitingUserApproval == YES` and macOS 15 `[activated disabled]`
            // (when the user toggled ProxyTap off in System Settings -> Network Extensions).
            anyDisabledOrAwaiting = YES;
        }
    }
    if (anyEnabledMatchingVersion) {
        atomic_store(&gNeedsApproval, NO);
        [self finishWithState:PT_EXT_STATE_ENABLED_MATCHING];
    } else if (anyDisabledOrAwaiting) {
        // If an upgraded extension is awaiting approval while an older one is still enabled,
        // surface NeedsApproval instead of silently running the stale extension.
        atomic_store(&gNeedsApproval, YES);
        [self finishWithState:PT_EXT_STATE_NEEDS_APPROVAL];
    } else if (anyEnabled) {
        atomic_store(&gNeedsApproval, NO);
        [self finishWithState:PT_EXT_STATE_ENABLED_STALE];
    } else {
        [self finishWithState:PT_EXT_STATE_NOT_INSTALLED];
    }
}

@end

static int32_t pt_query_extension_state_sync(double timeoutSeconds) {
    if (@available(macOS 12.0, *)) {
        PTExtensionPropertiesDelegate *delegate = [[PTExtensionPropertiesDelegate alloc] init];
        delegate.semaphore = dispatch_semaphore_create(0);
        delegate.extState = PT_EXT_STATE_UNKNOWN;

        @synchronized (pt_active_delegates()) {
            [pt_active_delegates() addObject:delegate];
        }

        OSSystemExtensionRequest *req =
            [OSSystemExtensionRequest propertiesRequestForExtension:kExtensionBundleID
                                                              queue:pt_bridge_queue()];
        req.delegate = delegate;
        [[OSSystemExtensionManager sharedManager] submitRequest:req];

        dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * NSEC_PER_SEC));
        if (dispatch_semaphore_wait(delegate.semaphore, deadline) != 0) {
            // Timed out; let terminal callback clean up `delegate` when it arrives, with a safety cap.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC)),
                           pt_bridge_queue(), ^{
                @synchronized (pt_active_delegates()) {
                    [pt_active_delegates() removeObject:delegate];
                }
            });
            return PT_EXT_STATE_UNKNOWN;
        }
        return delegate.extState;
    }
    return PT_EXT_STATE_UNKNOWN;
}

int32_t proxytap_transparent_status(char **out_error) {
    @autoreleasepool {
        if (!pt_is_in_applications()) {
            return PT_STATUS_NOT_IN_APPLICATIONS;
        }

        int32_t loadErrCode = PT_STATUS_OK;
        NSError *err = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(3.0, &loadErrCode, &err);
        int32_t extState = pt_query_extension_state_sync(2.0);
        if (extState == PT_EXT_STATE_NEEDS_APPROVAL) {
            atomic_store(&gExtensionActivatedThisRun, NO);
            return PT_STATUS_NEEDS_APPROVAL;
        }
        if (loadErrCode == PT_STATUS_OK && mgr && mgr.connection.status == NEVPNStatusConnected) {
            if (extState == PT_EXT_STATE_ENABLED_STALE) {
                // An older extension binary is still connected; report STOPPED so startup or
                // recovery upgrades and restarts the tunnel onto the bundled version.
                atomic_store(&gExtensionActivatedThisRun, NO);
                return PT_STATUS_STOPPED;
            }
            atomic_store(&gNeedsApproval, NO);
            return PT_STATUS_RUNNING;
        }

        if (loadErrCode != PT_STATUS_OK) {
            pt_set_error(out_error, pt_format_nserror(err));
            return loadErrCode;
        }
        if (!mgr) {
            if (pt_ext_state_is_enabled(extState)) {
                return PT_STATUS_STOPPED;
            }
            return atomic_load(&gNeedsApproval) ? PT_STATUS_NEEDS_APPROVAL : PT_STATUS_NOT_INSTALLED;
        }
        switch (mgr.connection.status) {
            case NEVPNStatusConnected:
                atomic_store(&gNeedsApproval, NO);
                return PT_STATUS_RUNNING;
            case NEVPNStatusConnecting:
            case NEVPNStatusReasserting:
                return PT_STATUS_STARTING;
            case NEVPNStatusDisconnected:
            case NEVPNStatusDisconnecting:
            case NEVPNStatusInvalid:
            default:
                if (pt_ext_state_is_enabled(extState)) {
                    return PT_STATUS_STOPPED;
                }
                return atomic_load(&gNeedsApproval) ? PT_STATUS_NEEDS_APPROVAL : PT_STATUS_STOPPED;
        }
    }
}

static int32_t pt_transparent_install_inner(char **out_error, BOOL *outTransientTimeout) {
    if (outTransientTimeout) {
        *outTransientTimeout = NO;
    }
    @autoreleasepool {
        if (!pt_is_in_applications()) {
            return PT_STATUS_NOT_IN_APPLICATIONS;
        }

        PTExtensionActivationDelegate *delegate = [[PTExtensionActivationDelegate alloc] init];
        delegate.semaphore = dispatch_semaphore_create(0);
        delegate.resultCode = PT_ERR_UNKNOWN;

        @synchronized (pt_active_delegates()) {
            [pt_active_delegates() addObject:delegate];
        }

        OSSystemExtensionRequest *req =
            [OSSystemExtensionRequest activationRequestForExtension:kExtensionBundleID
                                                              queue:pt_bridge_queue()];
        req.delegate = delegate;
        [[OSSystemExtensionManager sharedManager] submitRequest:req];

        dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC));
        long waited = dispatch_semaphore_wait(delegate.semaphore, deadline);

        int32_t code = PT_ERR_UNKNOWN;
        NSString *errMsg = nil;
        if (waited != 0) {
            if (outTransientTimeout) {
                *outTransientTimeout = YES;
            }
            code = PT_ERR_ACTIVATE_TIMEOUT;
            // Safety cap cleanup only if no callback ever arrived after timeout.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60 * NSEC_PER_SEC)),
                           pt_bridge_queue(), ^{
                @synchronized (pt_active_delegates()) {
                    [pt_active_delegates() removeObject:delegate];
                }
            });
        } else {
            code = delegate.resultCode;
            errMsg = delegate.errorMessage;
        }

        // On macOS 15+, if the user manually disabled an already-installed extension in
        // System Settings -> Network Extensions (`[activated disabled]`), `activationRequest`
        // returns `Completed` without firing `requestNeedsUserApproval:`. Verify the live
        // enabled state via `propertiesRequest` so we guide the user back to System Settings.
        if (code == PT_STATUS_OK) {
            int32_t postState = pt_query_extension_state_sync(2.0);
            if (postState == PT_EXT_STATE_NEEDS_APPROVAL) {
                atomic_store(&gNeedsApproval, YES);
                atomic_store(&gExtensionActivatedThisRun, NO);
                return PT_STATUS_NEEDS_APPROVAL;
            }
            atomic_store(
                &gExtensionActivatedThisRun,
                (postState == PT_EXT_STATE_ENABLED_MATCHING || postState == PT_EXT_STATE_UNKNOWN)
                    ? YES
                    : NO);
        } else if (code == PT_STATUS_NEEDS_APPROVAL) {
            atomic_store(&gExtensionActivatedThisRun, NO);
        }

        if (code < 0 && errMsg) {
            pt_set_error(out_error, errMsg);
        }
        return code;
    }
}

int32_t proxytap_transparent_install(char **out_error) {
    return pt_transparent_install_inner(out_error, NULL);
}

static int32_t pt_send_message_sync(NETunnelProviderSession *session,
                                    NSString *configStr,
                                    double timeoutSeconds,
                                    NSString **outDetail) {
    if (outDetail) {
        *outDetail = nil;
    }
    NSData *payload = [configStr dataUsingEncoding:NSUTF8StringEncoding];
    if (!payload) {
        return PT_ERR_INVALID_UTF8;
    }
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSData *replyData = nil;
    NSError *sendErr = nil;
    BOOL queued = [session sendProviderMessage:payload
                                   returnError:&sendErr
                               responseHandler:^(NSData * _Nullable responseData) {
        replyData = responseData;
        dispatch_semaphore_signal(sem);
    }];
    if (!queued) {
        if (outDetail) {
            *outDetail = pt_format_nserror(sendErr);
        }
        return PT_ERR_SYNC_FAILED;
    }
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * NSEC_PER_SEC));
    if (dispatch_semaphore_wait(sem, deadline) != 0) {
        return PT_ERR_SYNC_TIMEOUT;
    }
    if (replyData.length == 0) {
        return PT_ERR_SYNC_NO_ACK;
    }
    NSError *jsonErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:replyData options:0 error:&jsonErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        if (outDetail) {
            *outDetail = pt_format_nserror(jsonErr);
        }
        return PT_ERR_SYNC_INVALID_RESPONSE;
    }
    NSDictionary *dict = (NSDictionary *)parsed;
    if (![dict[@"ok"] boolValue]) {
        NSString *errDetail = [dict[@"error"] isKindOfClass:[NSString class]] ? dict[@"error"] : nil;
        if (outDetail && errDetail.length > 0) {
            *outDetail = errDetail;
        }
        return PT_ERR_SYNC_REJECTED;
    }
    NSString *expectedVer = nil;
    pt_bundled_extension_versions(&expectedVer, NULL);
    if (expectedVer.length > 0) {
        NSString *runningVer = [dict[@"bundle_version"] isKindOfClass:[NSString class]]
            ? dict[@"bundle_version"]
            : @"";
        if (![runningVer isEqualToString:expectedVer]) {
            if (outDetail) {
                *outDetail = [NSString stringWithFormat:@"running=%@, expected=%@",
                              runningVer.length > 0 ? runningVer : @"legacy",
                              expectedVer];
            }
            return PT_ERR_EXTENSION_VERSION_MISMATCH;
        }
    }
    return PT_STATUS_OK;
}

int32_t proxytap_transparent_start(const char *config_json, char **out_error) {
    @autoreleasepool {
        if (!config_json) {
            return PT_ERR_EMPTY_CONFIG;
        }
        NSString *configStr = [NSString stringWithUTF8String:config_json];
        if (!configStr) {
            return PT_ERR_INVALID_UTF8;
        }

        if (!pt_is_in_applications()) {
            return PT_STATUS_NOT_IN_APPLICATIONS;
        }

        int32_t preState = pt_query_extension_state_sync(2.0);
        if (preState == PT_EXT_STATE_NEEDS_APPROVAL) {
            atomic_store(&gExtensionActivatedThisRun, NO);
            return PT_STATUS_NEEDS_APPROVAL;
        }
        BOOL needsExtensionReplace = (preState != PT_EXT_STATE_ENABLED_MATCHING);
        BOOL skipInstall = (atomic_load(&gExtensionActivatedThisRun) && !needsExtensionReplace);
        BOOL didRunInstall = NO;
        if (!skipInstall) {
            didRunInstall = YES;
            char *installErr = NULL;
            BOOL installTransient = NO;
            int32_t installCode = pt_transparent_install_inner(&installErr, &installTransient);
            if (installCode != PT_STATUS_OK) {
                // On cold macOS boot, `sysextd` activation can transiently time out even
                // though the exact bundled extension version is already installed and enabled.
                // Never mask non-timeout activation failures or stale extension versions.
                if (installCode < 0 &&
                    installTransient &&
                    pt_query_extension_state_sync(2.0) == PT_EXT_STATE_ENABLED_MATCHING) {
                    free(installErr);
                } else {
                    if (installErr) {
                        if (out_error) {
                            *out_error = installErr;
                        } else {
                            free(installErr);
                        }
                    }
                    return installCode;
                }
            }
        }

        int32_t loadErrCode = PT_STATUS_OK;
        NSError *loadErr = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(5.0, &loadErrCode, &loadErr);
        if (loadErrCode != PT_STATUS_OK) {
            pt_set_error(out_error, pt_format_nserror(loadErr));
            return loadErrCode;
        }

        // If an existing enabled manager already has a live connected tunnel:
        // - When the system extension was just installed/upgraded, ALWAYS disconnect first so
        //   macOS spawns the newly activated extension binary instead of keeping the old PID.
        // - Otherwise try hot-syncing (which also validates `bundle_version == expectedVer`).
        if (mgr != nil && mgr.enabled && mgr.connection.status == NEVPNStatusConnected) {
            NETunnelProviderSession *liveSession = (NETunnelProviderSession *)mgr.connection;
            if (!needsExtensionReplace) {
                NSString *msgDetail = nil;
                int32_t syncCode = pt_send_message_sync(liveSession, configStr, 3.0, &msgDetail);
                if (syncCode == PT_STATUS_OK) {
                    return PT_STATUS_RUNNING;
                }
                if (syncCode == PT_ERR_SYNC_REJECTED) {
                    pt_set_error(out_error, msgDetail);
                    return syncCode;
                }
                if (syncCode == PT_ERR_EXTENSION_VERSION_MISMATCH && !didRunInstall) {
                    didRunInstall = YES;
                    char *installErr = NULL;
                    int32_t installCode = pt_transparent_install_inner(&installErr, NULL);
                    if (installCode != PT_STATUS_OK) {
                        if (installErr) {
                            if (out_error) {
                                *out_error = installErr;
                            } else {
                                free(installErr);
                            }
                        }
                        return installCode;
                    }
                }
            }
            // Upgraded extension, version mismatch, or unresponsive stale session: stop cleanly
            // and confirm disconnect before saving preferences and starting fresh.
            [liveSession stopVPNTunnel];
            if (!pt_wait_for_disconnect(liveSession, 3.0)) {
                return PT_ERR_STOP_UNHEALTHY_TIMEOUT;
            }
        }

        BOOL isNewManager = (mgr == nil);
        if (isNewManager) {
            mgr = [[NETransparentProxyManager alloc] init];
        }

        NETunnelProviderProtocol *proto = nil;
        if ([mgr.protocolConfiguration isKindOfClass:[NETunnelProviderProtocol class]]) {
            proto = (NETunnelProviderProtocol *)mgr.protocolConfiguration;
        } else {
            proto = [[NETunnelProviderProtocol alloc] init];
        }
        proto.providerBundleIdentifier = kExtensionBundleID;
        // Placeholder required by NETunnelProviderProtocol; actual live snapshot (including
        // ephemeral `mitm_internal_token` and optional custom proxy credentials) is passed
        // strictly in memory via `startVPNTunnelWithOptions:` / `sendProviderMessage:` and
        // MUST NEVER be persisted into `providerConfiguration`. Setting an empty dict here
        // also scrubs any legacy `config_json` saved by older versions.
        proto.serverAddress = @"127.0.0.1";
        proto.providerConfiguration = @{};

        mgr.localizedDescription = kManagerDescription;
        mgr.protocolConfiguration = proto;
        mgr.onDemandEnabled = NO;
        mgr.enabled = YES;

        // First-time `saveToPreferencesWithCompletionHandler:` displays the macOS modal
        // "Would Like to Add Proxy Configurations" consent sheet. Bring the app forward so
        // the sheet is visible and allow up to 60s for the user to click Allow.
        if (isNewManager) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (@available(macOS 14.0, *)) {
                    [NSApp activate];
                } else {
                    [[NSRunningApplication currentApplication] activateWithOptions:0];
                }
            });
        }

        // Save preferences, then reload before starting tunnel (Apple NE requirement).
        dispatch_semaphore_t saveSem = dispatch_semaphore_create(0);
        __block NSError *saveErr = nil;
        [mgr saveToPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
            saveErr = error;
            dispatch_semaphore_signal(saveSem);
        }];
        int64_t saveTimeoutSec = isNewManager ? 60 : 15;
        if (dispatch_semaphore_wait(saveSem, dispatch_time(DISPATCH_TIME_NOW, saveTimeoutSec * NSEC_PER_SEC)) != 0) {
            return PT_ERR_SAVE_PREFS_TIMEOUT;
        }
        if (saveErr) {
            if ([saveErr.domain isEqualToString:NEVPNErrorDomain] &&
                saveErr.code == NEVPNErrorConfigurationReadWriteFailed) {
                return PT_ERR_PERMISSION_DENIED;
            }
            pt_set_error(out_error, pt_format_nserror(saveErr));
            return PT_ERR_SAVE_PREFS_FAILED;
        }

        dispatch_semaphore_t reloadSem = dispatch_semaphore_create(0);
        __block NSError *reloadErr = nil;
        [mgr loadFromPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
            reloadErr = error;
            dispatch_semaphore_signal(reloadSem);
        }];
        if (dispatch_semaphore_wait(reloadSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC))) != 0) {
            return PT_ERR_RELOAD_PREFS_TIMEOUT;
        }
        if (reloadErr) {
            pt_set_error(out_error, pt_format_nserror(reloadErr));
            return PT_ERR_RELOAD_PREFS_FAILED;
        }

        NETunnelProviderSession *session = (NETunnelProviderSession *)mgr.connection;
        if (session.status == NEVPNStatusConnected) {
            if (!needsExtensionReplace) {
                NSString *msgDetail = nil;
                int32_t syncCode = pt_send_message_sync(session, configStr, 3.0, &msgDetail);
                if (syncCode == PT_STATUS_OK) {
                    return PT_STATUS_RUNNING;
                }
                if (syncCode == PT_ERR_SYNC_REJECTED) {
                    pt_set_error(out_error, msgDetail);
                    return syncCode;
                }
            }
            [session stopVPNTunnel];
            if (!pt_wait_for_disconnect(session, 3.0)) {
                return PT_ERR_STOP_UNHEALTHY_TIMEOUT;
            }
        } else if (session.status == NEVPNStatusDisconnecting) {
            if (!pt_wait_for_disconnect(session, 3.0)) {
                return PT_ERR_WAIT_DISCONNECT_TIMEOUT;
            }
        }

        dispatch_semaphore_t connSem = dispatch_semaphore_create(0);
        NSObject *stateLock = [[NSObject alloc] init];
        __block NEVPNStatus observedStatus = session.status;
        __block BOOL sawConnecting = (session.status == NEVPNStatusConnecting ||
                                      session.status == NEVPNStatusReasserting);
        id observer = [[NSNotificationCenter defaultCenter]
            addObserverForName:NEVPNStatusDidChangeNotification
                        object:session
                         queue:nil
                    usingBlock:^(NSNotification * _Nonnull note) {
            (void)note;
            NEVPNStatus st = session.status;
            BOOL shouldSignal = NO;
            @synchronized (stateLock) {
                observedStatus = st;
                if (st == NEVPNStatusConnecting || st == NEVPNStatusReasserting) {
                    sawConnecting = YES;
                } else if (st == NEVPNStatusConnected) {
                    shouldSignal = YES;
                } else if (sawConnecting &&
                           (st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid)) {
                    // Only abort early if the tunnel actually entered Connecting/Reasserting and
                    // dropped back to Disconnected — never abort on a stale pre-start Disconnected
                    // notification delivered right after `loadFromPreferencesWithCompletionHandler:`.
                    shouldSignal = YES;
                }
            }
            if (shouldSignal) {
                dispatch_semaphore_signal(connSem);
            }
        }];

        NSError *startErr = nil;
        BOOL started = [session startVPNTunnelWithOptions:@{ kConfigJsonKey: configStr }
                                           andReturnError:&startErr];
        if (!started) {
            [[NSNotificationCenter defaultCenter] removeObserver:observer];
            pt_set_error(out_error, pt_format_nserror(startErr));
            return PT_ERR_START_TUNNEL_FAILED;
        }

        if (session.status != NEVPNStatusConnected) {
            (void)dispatch_semaphore_wait(connSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12000 * NSEC_PER_MSEC)));
        }
        [[NSNotificationCenter defaultCenter] removeObserver:observer];

        NEVPNStatus observedSnapshot = NEVPNStatusInvalid;
        @synchronized (stateLock) {
            observedSnapshot = observedStatus;
        }
        NEVPNStatus finalStatus = session.status;
        if (finalStatus == NEVPNStatusConnected) {
            // Confirm via an in-memory IPC handshake that the newly connected extension process
            // actually matches the bundled `CFBundleVersion` (never silently run a stale binary).
            NSString *verifyDetail = nil;
            int32_t verifyCode = pt_send_message_sync(session, configStr, 3.0, &verifyDetail);
            if (verifyCode == PT_ERR_EXTENSION_VERSION_MISMATCH) {
                atomic_store(&gExtensionActivatedThisRun, NO);
                pt_set_error(out_error, verifyDetail);
                return verifyCode;
            }
            if (verifyCode == PT_ERR_SYNC_REJECTED) {
                pt_set_error(out_error, verifyDetail);
                return verifyCode;
            }
            return PT_STATUS_RUNNING;
        }
        if (finalStatus == NEVPNStatusConnecting || finalStatus == NEVPNStatusReasserting) {
            return PT_STATUS_STARTING;
        }
        if (observedSnapshot == NEVPNStatusDisconnected ||
            finalStatus == NEVPNStatusDisconnected ||
            finalStatus == NEVPNStatusInvalid) {
            NSError *disconnectErr = pt_fetch_last_disconnect_error(session, 1.5);
            if (disconnectErr) {
                pt_set_error(out_error, pt_format_nserror(disconnectErr));
            }
            return PT_ERR_TUNNEL_DISCONNECTED;
        }
        return PT_STATUS_STARTING;
    }
}

int32_t proxytap_transparent_sync(const char *config_json, char **out_error) {
    @autoreleasepool {
        if (!config_json) {
            return PT_STATUS_OK;
        }
        NSString *configStr = [NSString stringWithUTF8String:config_json];
        if (!configStr) {
            return PT_ERR_INVALID_UTF8;
        }
        int32_t loadErrCode = PT_STATUS_OK;
        NSError *loadErr = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(2.0, &loadErrCode, &loadErr);
        if (loadErrCode != PT_STATUS_OK) {
            pt_set_error(out_error, pt_format_nserror(loadErr));
            return loadErrCode;
        }
        if (!mgr) {
            return PT_ERR_NOT_CONFIGURED;
        }
        NETunnelProviderSession *session = (NETunnelProviderSession *)mgr.connection;
        if (session.status != NEVPNStatusConnected && session.status != NEVPNStatusConnecting) {
            return PT_ERR_NOT_CONNECTED;
        }
        NSString *msgDetail = nil;
        int32_t syncCode = pt_send_message_sync(session, configStr, 3.0, &msgDetail);
        if (syncCode != PT_STATUS_OK) {
            pt_set_error(out_error, msgDetail);
            return syncCode;
        }
        return PT_STATUS_OK;
    }
}

int32_t proxytap_transparent_stop(char **out_error) {
    @autoreleasepool {
        int32_t loadErrCode = PT_STATUS_OK;
        NSError *loadErr = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(2.0, &loadErrCode, &loadErr);
        if (loadErrCode != PT_STATUS_OK) {
            pt_set_error(out_error, pt_format_nserror(loadErr));
            return loadErrCode;
        }
        if (!mgr) {
            return PT_STATUS_OK;
        }
        NEVPNConnection *conn = mgr.connection;
        if (conn.status == NEVPNStatusDisconnected || conn.status == NEVPNStatusInvalid) {
            return PT_STATUS_OK;
        }
        [conn stopVPNTunnel];
        if (!pt_wait_for_disconnect(conn, 1.8)) {
            return PT_ERR_STOP_TIMEOUT;
        }
        return PT_STATUS_OK;
    }
}

void proxytap_open_network_extension_settings(void) {
    @autoreleasepool {
        NSURL *url = [NSURL URLWithString:@"x-apple.systempreferences:com.apple.LoginItems-Settings.extension"];
        if (url) {
            [[NSWorkspace sharedWorkspace] openURL:url];
        }
    }
}

void proxytap_free_c_string(char *ptr) {
    if (ptr != NULL) {
        free(ptr);
    }
}
