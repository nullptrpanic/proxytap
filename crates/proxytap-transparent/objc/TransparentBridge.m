#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <SystemExtensions/SystemExtensions.h>
#import <NetworkExtension/NetworkExtension.h>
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

static dispatch_queue_t pt_bridge_queue(void) {
    static dispatch_queue_t queue = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        queue = dispatch_queue_create("com.nullptrpanic.proxytap.transparent.bridge", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

static BOOL gNeedsApproval = NO;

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

@interface PTExtensionActivationDelegate : NSObject <OSSystemExtensionRequestDelegate>
@property (nonatomic, strong) dispatch_semaphore_t semaphore;
@property (nonatomic, assign) int32_t resultCode;
@property (nonatomic, copy, nullable) NSString *errorMessage;
@property (nonatomic, assign) BOOL signaled;
@end

@implementation PTExtensionActivationDelegate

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
    gNeedsApproval = YES;
    [self signalOnceWithCode:PT_STATUS_NEEDS_APPROVAL error:nil];
}

- (void)request:(OSSystemExtensionRequest *)request
didFinishWithResult:(OSSystemExtensionRequestResult)result {
    (void)request;
    if (result == OSSystemExtensionRequestCompleted) {
        gNeedsApproval = NO;
        [self signalOnceWithCode:PT_STATUS_OK error:nil];
    } else {
        gNeedsApproval = YES;
        [self signalOnceWithCode:PT_STATUS_NEEDS_APPROVAL error:@"系统扩展将在重启后生效"];
    }
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    (void)request;
    NSString *desc = error.localizedDescription ?: @"激活系统扩展失败";
    [self signalOnceWithCode:PT_STATUS_ERROR error:desc];
}

@end

// Keep active delegates retained until their callbacks arrive or timeout expires.
static NSMutableSet<PTExtensionActivationDelegate *> *pt_active_delegates(void) {
    static NSMutableSet<PTExtensionActivationDelegate *> *set = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        set = [NSMutableSet set];
    });
    return set;
}

int32_t proxytap_transparent_status(char **out_error) {
    @autoreleasepool {
        if (!pt_is_in_applications()) {
            return PT_STATUS_NOT_IN_APPLICATIONS;
        }
        NSError *err = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(3.0, &err);
        if (err) {
            pt_set_error(out_error, err.localizedDescription);
            return PT_STATUS_ERROR;
        }
        if (!mgr) {
            return gNeedsApproval ? PT_STATUS_NEEDS_APPROVAL : PT_STATUS_NOT_INSTALLED;
        }
        switch (mgr.connection.status) {
            case NEVPNStatusConnected:
                gNeedsApproval = NO;
                return PT_STATUS_RUNNING;
            case NEVPNStatusConnecting:
            case NEVPNStatusReasserting:
                return PT_STATUS_STARTING;
            case NEVPNStatusDisconnected:
            case NEVPNStatusDisconnecting:
            case NEVPNStatusInvalid:
            default:
                return gNeedsApproval ? PT_STATUS_NEEDS_APPROVAL : PT_STATUS_STOPPED;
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

        dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC));
        long waited = dispatch_semaphore_wait(delegate.semaphore, deadline);

        int32_t code = PT_STATUS_ERROR;
        NSString *errMsg = nil;
        if (waited != 0) {
            errMsg = @"激活系统扩展超时，请检查系统设置中的网络扩展权限";
        } else {
            code = delegate.resultCode;
            errMsg = delegate.errorMessage;
        }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                       pt_bridge_queue(), ^{
            @synchronized (pt_active_delegates()) {
                [pt_active_delegates() removeObject:delegate];
            }
        });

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
        return NO;
    }
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSError *sendErr = nil;
    BOOL queued = [session sendProviderMessage:payload
                                   returnError:&sendErr
                               responseHandler:^(NSData * _Nullable responseData) {
        (void)responseData;
        dispatch_semaphore_signal(sem);
    }];
    if (!queued) {
        if (outErr) {
            *outErr = sendErr;
        }
        return NO;
    }
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * NSEC_PER_SEC));
    (void)dispatch_semaphore_wait(sem, deadline);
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
        NETransparentProxyManager *mgr = pt_load_manager_sync(4.0, &loadErr);
        if (loadErr) {
            pt_set_error(out_error, loadErr.localizedDescription);
            return PT_STATUS_ERROR;
        }
        if (!mgr) {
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

        // Save preferences, then reload before starting tunnel (Apple NE requirement).
        dispatch_semaphore_t saveSem = dispatch_semaphore_create(0);
        __block NSError *saveErr = nil;
        [mgr saveToPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
            saveErr = error;
            dispatch_semaphore_signal(saveSem);
        }];
        if (dispatch_semaphore_wait(saveSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC))) != 0) {
            pt_set_error(out_error, @"保存透明代理网络配置超时");
            return PT_STATUS_ERROR;
        }
        if (saveErr) {
            pt_set_error(out_error, saveErr.localizedDescription);
            return PT_STATUS_ERROR;
        }

        dispatch_semaphore_t reloadSem = dispatch_semaphore_create(0);
        __block NSError *reloadErr = nil;
        [mgr loadFromPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
            reloadErr = error;
            dispatch_semaphore_signal(reloadSem);
        }];
        if (dispatch_semaphore_wait(reloadSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC))) != 0) {
            pt_set_error(out_error, @"重载透明代理网络配置超时");
            return PT_STATUS_ERROR;
        }
        if (reloadErr) {
            pt_set_error(out_error, reloadErr.localizedDescription);
            return PT_STATUS_ERROR;
        }

        NETunnelProviderSession *session = (NETunnelProviderSession *)mgr.connection;
        if (session.status == NEVPNStatusConnected) {
            NSError *msgErr = nil;
            pt_send_message_sync(session, configStr, 2.0, &msgErr);
            return PT_STATUS_RUNNING;
        }

        dispatch_semaphore_t connSem = dispatch_semaphore_create(0);
        __block NEVPNStatus observedStatus = session.status;
        id observer = [[NSNotificationCenter defaultCenter]
            addObserverForName:NEVPNStatusDidChangeNotification
                        object:session
                         queue:nil
                    usingBlock:^(NSNotification * _Nonnull note) {
            (void)note;
            NEVPNStatus st = session.status;
            observedStatus = st;
            if (st == NEVPNStatusConnected || st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid) {
                dispatch_semaphore_signal(connSem);
            }
        }];

        NSError *startErr = nil;
        BOOL started = [session startVPNTunnelWithOptions:@{ kConfigJsonKey: configStr }
                                           andReturnError:&startErr];
        if (!started) {
            [[NSNotificationCenter defaultCenter] removeObserver:observer];
            pt_set_error(out_error, startErr ? startErr.localizedDescription : @"启动透明代理隧道失败");
            return PT_STATUS_ERROR;
        }

        if (session.status != NEVPNStatusConnected) {
            (void)dispatch_semaphore_wait(connSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2500 * NSEC_PER_MSEC)));
        }
        [[NSNotificationCenter defaultCenter] removeObserver:observer];

        NEVPNStatus finalStatus = session.status;
        if (finalStatus == NEVPNStatusConnected) {
            NSError *msgErr = nil;
            pt_send_message_sync(session, configStr, 1.5, &msgErr);
            return PT_STATUS_RUNNING;
        }
        if (finalStatus == NEVPNStatusConnecting || finalStatus == NEVPNStatusReasserting) {
            return PT_STATUS_STARTING;
        }
        if (observedStatus == NEVPNStatusDisconnected || finalStatus == NEVPNStatusDisconnected) {
            pt_set_error(out_error, @"透明代理隧道未能保持连接，请检查系统扩展授权状态");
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
            pt_set_error(out_error, loadErr.localizedDescription);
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
        if (!pt_send_message_sync(session, configStr, 2.0, &msgErr) && msgErr) {
            pt_set_error(out_error, msgErr.localizedDescription);
            return PT_STATUS_ERROR;
        }
        return PT_STATUS_OK;
    }
}

int32_t proxytap_transparent_stop(char **out_error) {
    @autoreleasepool {
        NSError *loadErr = nil;
        NETransparentProxyManager *mgr = pt_load_manager_sync(1.2, &loadErr);
        if (loadErr) {
            pt_set_error(out_error, loadErr.localizedDescription);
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
        NSString *urlStr = nil;
        if (@available(macOS 15.0, *)) {
            urlStr = @"x-apple.systempreferences:com.apple.LoginItems-Settings.extension";
        } else {
            urlStr = @"x-apple.systempreferences:com.apple.preference.security?General";
        }
        NSURL *url = [NSURL URLWithString:urlStr];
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
