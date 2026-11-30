#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <SystemExtensions/SystemExtensions.h>
#import <NetworkExtension/NetworkExtension.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static NSString *const kExtensionBundleID = @"com.nullptrpanic.proxytap.extension";
static NSString *const kManagerDescription = @"ProxyTap Transparent Proxy";
static NSString *const kConfigJsonKey = @"config_json";

enum {
    PT_STATUS_ERROR = -1,
    PT_STATUS_OK = 0,
    PT_STATUS_NOT_IN_APPLICATIONS = 1,
    PT_STATUS_NOT_INSTALLED = 2,
    PT_STATUS_NEEDS_APPROVAL = 3,
    PT_STATUS_STOPPED = 4,
    PT_STATUS_STARTING = 5,
    PT_STATUS_RUNNING = 6,
};

enum {
    PT_EXT_STATE_UNKNOWN = 0,
    PT_EXT_STATE_NOT_INSTALLED = 1,
    PT_EXT_STATE_NEEDS_APPROVAL = 2,
    PT_EXT_STATE_ENABLED = 3,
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

static NSString *pt_format_error(NSError * _Nullable error, NSString *fallback) {
    if (!error) {
        return fallback ?: @"Unknown error";
    }
    NSString *desc = error.localizedDescription.length > 0 ? error.localizedDescription : (fallback ?: @"Unknown error");
    NSError *underlying = error.userInfo[NSUnderlyingErrorKey];
    if (underlying && underlying.localizedDescription.length > 0) {
        return [NSString stringWithFormat:@"%@ (%@ Code=%ld: %@)",
                desc,
                error.domain ?: @"Error",
                (long)error.code,
                underlying.localizedDescription];
    }
    return [NSString stringWithFormat:@"%@ (%@ Code=%ld)",
            desc,
            error.domain ?: @"Error",
            (long)error.code];
}

static void pt_set_error(char **out_error, NSString *message) {
    if (out_error == NULL) {
        return;
    }
    const char *utf8 = message ? message.UTF8String : "Unknown error";
    *out_error = strdup(utf8 ? utf8 : "Unknown error");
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

static NETransparentProxyManager *pt_load_manager_sync(double timeoutSeconds, NSError **outErr) {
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
        if (outErr) {
            *outErr = [NSError errorWithDomain:@"com.nullptrpanic.proxytap.transparent"
                                          code:-1001
                                      userInfo:@{NSLocalizedDescriptionKey: @"加载透明代理配置超时"}];
        }
        return nil;
    }
    if (outErr) {
        *outErr = loadErr;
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
        [self signalOnceWithCode:PT_STATUS_NEEDS_APPROVAL error:@"系统扩展将在重启后生效"];
    }
    [self releaseSelfFromActiveSet];
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    (void)request;
    NSString *desc = pt_format_error(error, @"激活系统扩展失败");
    [self signalOnceWithCode:PT_STATUS_ERROR error:desc];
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
    BOOL anyEnabled = NO;
    BOOL anyDisabledOrAwaiting = NO;
    for (OSSystemExtensionProperties *prop in properties) {
        if (prop.isUninstalling) {
            continue;
        }
        if (prop.isEnabled) {
            anyEnabled = YES;
        } else {
            // Covers BOTH `isAwaitingUserApproval == YES` and macOS 15 `[activated disabled]`
            // (when the user toggled ProxyTap off in System Settings -> Network Extensions).
            anyDisabledOrAwaiting = YES;
        }
    }
    if (anyEnabled) {
        atomic_store(&gNeedsApproval, NO);
        [self finishWithState:PT_EXT_STATE_ENABLED];
    } else if (anyDisabledOrAwaiting) {
        atomic_store(&gNeedsApproval, YES);
        [self finishWithState:PT_EXT_STATE_NEEDS_APPROVAL];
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

        int32_t extState = pt_query_extension_state_sync(2.0);
        if (extState == PT_EXT_STATE_NEEDS_APPROVAL) {
            return PT_STATUS_NEEDS_APPROVAL;
        }

        NSError *err = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(3.0, &err);
        if (err) {
            pt_set_error(out_error, pt_format_error(err, @"加载透明代理配置超时"));
            return PT_STATUS_ERROR;
        }
        if (!mgr) {
            if (extState == PT_EXT_STATE_ENABLED) {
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
                if (extState == PT_EXT_STATE_ENABLED) {
                    return PT_STATUS_STOPPED;
                }
                return atomic_load(&gNeedsApproval) ? PT_STATUS_NEEDS_APPROVAL : PT_STATUS_STOPPED;
        }
    }
}

int32_t proxytap_transparent_install(char **out_error) {
    @autoreleasepool {
        if (!pt_is_in_applications()) {
            return PT_STATUS_NOT_IN_APPLICATIONS;
        }

        PTExtensionActivationDelegate *delegate = [[PTExtensionActivationDelegate alloc] init];
        delegate.semaphore = dispatch_semaphore_create(0);
        delegate.resultCode = PT_STATUS_ERROR;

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

        int32_t code = PT_STATUS_ERROR;
        NSString *errMsg = nil;
        if (waited != 0) {
            errMsg = @"激活系统扩展超时，请检查系统设置中的网络扩展权限";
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
                return PT_STATUS_NEEDS_APPROVAL;
            }
        }

        if (code == PT_STATUS_ERROR && errMsg) {
            pt_set_error(out_error, errMsg);
        }
        return code;
    }
}

static BOOL pt_send_message_sync(NETunnelProviderSession *session,
                                 NSString *configStr,
                                 double timeoutSeconds,
                                 NSError **outErr) {
    NSData *payload = [configStr dataUsingEncoding:NSUTF8StringEncoding];
    if (!payload) {
        if (outErr) {
            *outErr = [NSError errorWithDomain:@"com.nullptrpanic.proxytap.transparent"
                                          code:-1002
                                      userInfo:@{NSLocalizedDescriptionKey: @"透明代理配置不是有效 UTF-8"}];
        }
        return NO;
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
        if (outErr) {
            *outErr = sendErr;
        }
        return NO;
    }
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * NSEC_PER_SEC));
    if (dispatch_semaphore_wait(sem, deadline) != 0) {
        if (outErr) {
            *outErr = [NSError errorWithDomain:@"com.nullptrpanic.proxytap.transparent"
                                          code:-1003
                                      userInfo:@{NSLocalizedDescriptionKey: @"同步透明代理配置超时"}];
        }
        return NO;
    }
    if (replyData.length == 0) {
        if (outErr) {
            *outErr = [NSError errorWithDomain:@"com.nullptrpanic.proxytap.transparent"
                                          code:-1004
                                      userInfo:@{NSLocalizedDescriptionKey: @"透明代理扩展未返回配置同步确认"}];
        }
        return NO;
    }
    NSError *jsonErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:replyData options:0 error:&jsonErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        if (outErr) {
            *outErr = [NSError errorWithDomain:@"com.nullptrpanic.proxytap.transparent"
                                          code:-1005
                                      userInfo:@{NSLocalizedDescriptionKey: @"透明代理扩展返回了无效的配置同步响应"}];
        }
        return NO;
    }
    NSDictionary *dict = (NSDictionary *)parsed;
    if (![dict[@"ok"] boolValue]) {
        NSString *errDetail = [dict[@"error"] isKindOfClass:[NSString class]] ? dict[@"error"] : nil;
        NSString *msg = errDetail.length > 0
            ? [NSString stringWithFormat:@"透明代理扩展拒绝了配置更新：%@", errDetail]
            : @"透明代理扩展拒绝了配置更新";
        if (outErr) {
            *outErr = [NSError errorWithDomain:@"com.nullptrpanic.proxytap.transparent"
                                          code:-1006
                                      userInfo:@{NSLocalizedDescriptionKey: msg}];
        }
        return NO;
    }
    return YES;
}

int32_t proxytap_transparent_start(const char *config_json, char **out_error) {
    @autoreleasepool {
        if (!config_json) {
            pt_set_error(out_error, @"透明代理配置为空");
            return PT_STATUS_ERROR;
        }
        NSString *configStr = [NSString stringWithUTF8String:config_json];
        if (!configStr) {
            pt_set_error(out_error, @"透明代理配置不是有效 UTF-8");
            return PT_STATUS_ERROR;
        }

        int32_t installCode = proxytap_transparent_install(out_error);
        if (installCode != PT_STATUS_OK) {
            return installCode;
        }

        NSError *loadErr = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(5.0, &loadErr);
        if (loadErr) {
            pt_set_error(out_error, pt_format_error(loadErr, @"加载透明代理配置超时"));
            return PT_STATUS_ERROR;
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
        // Placeholder required by NETunnelProviderProtocol; actual proxy endpoint comes from config_json.
        proto.serverAddress = @"127.0.0.1";
        proto.providerConfiguration = @{ kConfigJsonKey: configStr };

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
            pt_set_error(out_error, @"保存透明代理网络配置超时");
            return PT_STATUS_ERROR;
        }
        if (saveErr) {
            if ([saveErr.domain isEqualToString:NEVPNErrorDomain] &&
                saveErr.code == NEVPNErrorConfigurationReadWriteFailed) {
                pt_set_error(out_error, @"未授予添加代理配置权限，请重新开启透明代理并在系统弹窗中点击「允许」");
            } else {
                pt_set_error(out_error, pt_format_error(saveErr, @"保存透明代理网络配置失败"));
            }
            return PT_STATUS_ERROR;
        }

        dispatch_semaphore_t reloadSem = dispatch_semaphore_create(0);
        __block NSError *reloadErr = nil;
        [mgr loadFromPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
            reloadErr = error;
            dispatch_semaphore_signal(reloadSem);
        }];
        if (dispatch_semaphore_wait(reloadSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC))) != 0) {
            pt_set_error(out_error, @"重载透明代理网络配置超时");
            return PT_STATUS_ERROR;
        }
        if (reloadErr) {
            pt_set_error(out_error, pt_format_error(reloadErr, @"重载透明代理网络配置失败"));
            return PT_STATUS_ERROR;
        }

        NETunnelProviderSession *session = (NETunnelProviderSession *)mgr.connection;
        if (session.status == NEVPNStatusConnected) {
            NSError *msgErr = nil;
            if (!pt_send_message_sync(session, configStr, 3.0, &msgErr)) {
                pt_set_error(out_error, pt_format_error(msgErr, @"同步透明代理配置失败"));
                return PT_STATUS_ERROR;
            }
            return PT_STATUS_RUNNING;
        }

        dispatch_semaphore_t connSem = dispatch_semaphore_create(0);
        NSObject *stateLock = [[NSObject alloc] init];
        __block NEVPNStatus observedStatus = session.status;
        __block BOOL sawConnecting = (session.status == NEVPNStatusConnecting ||
                                      session.status == NEVPNStatusReasserting);
        __block BOOL startIssued = NO;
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
                } else if ((sawConnecting || startIssued) &&
                           (st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid)) {
                    shouldSignal = YES;
                }
            }
            if (shouldSignal) {
                dispatch_semaphore_signal(connSem);
            }
        }];

        @synchronized (stateLock) {
            startIssued = YES;
        }
        NSError *startErr = nil;
        BOOL started = [session startVPNTunnelWithOptions:@{ kConfigJsonKey: configStr }
                                           andReturnError:&startErr];
        if (!started) {
            [[NSNotificationCenter defaultCenter] removeObserver:observer];
            pt_set_error(out_error, pt_format_error(startErr, @"启动透明代理隧道失败"));
            return PT_STATUS_ERROR;
        }

        if (session.status != NEVPNStatusConnected) {
            (void)dispatch_semaphore_wait(connSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8000 * NSEC_PER_MSEC)));
        }
        [[NSNotificationCenter defaultCenter] removeObserver:observer];

        NEVPNStatus observedSnapshot = NEVPNStatusInvalid;
        @synchronized (stateLock) {
            observedSnapshot = observedStatus;
        }
        NEVPNStatus finalStatus = session.status;
        if (finalStatus == NEVPNStatusConnected) {
            // `startProxy` already applied `configStr` from `startVPNTunnelWithOptions:` / `providerConfiguration`.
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
                pt_set_error(out_error, pt_format_error(disconnectErr, @"透明代理隧道未能保持连接，请检查系统扩展授权状态"));
            } else {
                pt_set_error(out_error, @"透明代理隧道未能保持连接，请检查系统扩展授权状态");
            }
            return PT_STATUS_ERROR;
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
            pt_set_error(out_error, @"透明代理配置不是有效 UTF-8");
            return PT_STATUS_ERROR;
        }
        NSError *loadErr = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(2.0, &loadErr);
        if (loadErr) {
            pt_set_error(out_error, pt_format_error(loadErr, @"加载透明代理配置超时"));
            return PT_STATUS_ERROR;
        }
        if (!mgr) {
            return PT_STATUS_OK;
        }
        NETunnelProviderSession *session = (NETunnelProviderSession *)mgr.connection;
        if (session.status != NEVPNStatusConnected && session.status != NEVPNStatusConnecting) {
            return PT_STATUS_OK;
        }
        NSError *msgErr = nil;
        if (!pt_send_message_sync(session, configStr, 3.0, &msgErr)) {
            pt_set_error(out_error, pt_format_error(msgErr, @"同步透明代理配置失败"));
            return PT_STATUS_ERROR;
        }
        // Best-effort persist the latest snapshot into `providerConfiguration` so a macOS
        // system-initiated extension restart never boots with stale rules or MITM settings.
        if ([mgr.protocolConfiguration isKindOfClass:[NETunnelProviderProtocol class]]) {
            NETunnelProviderProtocol *proto =
                (NETunnelProviderProtocol *)[mgr.protocolConfiguration copy];
            proto.providerConfiguration = @{ kConfigJsonKey: configStr };
            mgr.protocolConfiguration = proto;
            dispatch_semaphore_t saveSem = dispatch_semaphore_create(0);
            [mgr saveToPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
                (void)error;
                dispatch_semaphore_signal(saveSem);
            }];
            (void)dispatch_semaphore_wait(saveSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2000 * NSEC_PER_MSEC)));
        }
        return PT_STATUS_OK;
    }
}

int32_t proxytap_transparent_stop(char **out_error) {
    @autoreleasepool {
        NSError *loadErr = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(1.2, &loadErr);
        if (loadErr) {
            pt_set_error(out_error, pt_format_error(loadErr, @"加载透明代理配置超时"));
            return PT_STATUS_ERROR;
        }
        if (!mgr) {
            return PT_STATUS_OK;
        }
        NEVPNConnection *conn = mgr.connection;
        if (conn.status == NEVPNStatusDisconnected || conn.status == NEVPNStatusInvalid) {
            return PT_STATUS_OK;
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

        [conn stopVPNTunnel];

        if (conn.status != NEVPNStatusDisconnected && conn.status != NEVPNStatusInvalid) {
            (void)dispatch_semaphore_wait(stopSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1200 * NSEC_PER_MSEC)));
        }
        [[NSNotificationCenter defaultCenter] removeObserver:observer];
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
