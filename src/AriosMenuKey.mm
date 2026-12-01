// ============================================================================
// ARVIPP FULL METAL UI & PASS-THROUGH OVERLAY ENGINE — COMPLETE BUILD
// File: src/AriosMenuKey.mm
// ============================================================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Metal/Metal.h>
#import <MetalKit/MetalKit.h>
#import <QuartzCore/QuartzCore.h>
#import <Security/Security.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CommonCrypto/CommonDigest.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <simd/simd.h>
#import <mach/mach_time.h>

// ============================================================================
// SECTION 1: CONSTANTS, PALETTE & VERTEX STRUCTURES
// ============================================================================

static NSString * const kARSuiteDomain      = @"com.arios.arvipp.metal.overlay";
static NSString * const kARVaultService     = @"com.arios.arvipp.keychain.vault";
static NSTimeInterval const kARStartupLockSec = 30.0;

typedef struct __attribute__((packed)) {
    float x;
    float y;
} ARVec2;

typedef struct __attribute__((packed)) {
    float r;
    float g;
    float b;
    float a;
} ARVec4;

typedef struct __attribute__((packed)) {
    ARVec2 position;
    ARVec4 color;
} ARMetalVertex;

static inline ARVec4 ARColorRGBA(float r, float g, float b, float a) {
    ARVec4 c = { r, g, b, a };
    return c;
}

static inline ARVec4 ARPaletteBgDark(void)     { return ARColorRGBA(0.06f, 0.06f, 0.09f, 0.94f); }
static inline ARVec4 ARPaletteAccentCyan(void) { return ARColorRGBA(0.00f, 0.85f, 0.95f, 1.00f); }
static inline ARVec4 ARPaletteAccentPurp(void) { return ARColorRGBA(0.58f, 0.24f, 0.96f, 1.00f); }
static inline ARVec4 ARPaletteAlertRed(void)   { return ARColorRGBA(0.95f, 0.22f, 0.32f, 1.00f); }

// ============================================================================
// SECTION 2: CRYPTO & KEYCHAIN VAULT HELPERS
// ============================================================================

static NSString *ARComputeSHA256(NSString *input) {
    if (!input) return @"";
    NSData *data = [input dataUsingEncoding:NSUTF8StringEncoding];
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static NSString *ARComputeMD5Legacy(NSString *input) {
    if (!input) return @"";
    NSData *data = [input dataUsingEncoding:NSUTF8StringEncoding];
    uint8_t digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static NSString *ARMultiRoundHash(NSString *seed, NSUInteger rounds) {
    NSString *acc = seed ?: @"ARVIPP_SEED";
    for (NSUInteger i = 0; i < rounds; i++) {
        acc = ARComputeSHA256([NSString stringWithFormat:@"%@:%lu:%@", acc, (unsigned long)i, ARComputeMD5Legacy(acc)]);
    }
    return acc;
}

static BOOL ARVaultStoreValue(NSString *key, NSString *value) {
    if (!key || !value) return NO;
    NSString *hashedKey = ARComputeSHA256(key);
    NSData *valData = [value dataUsingEncoding:NSUTF8StringEncoding];

    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kARVaultService,
        (__bridge id)kSecAttrAccount: hashedKey
    };
    SecItemDelete((__bridge CFDictionaryRef)query);

    NSMutableDictionary *attrs = [query mutableCopy];
    attrs[(__bridge id)kSecValueData] = valData;
    attrs[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;

    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)attrs, NULL);
    return (status == errSecSuccess);
}

static NSString *ARVaultLoadValue(NSString *key) {
    if (!key) return nil;
    NSString *hashedKey = ARComputeSHA256(key);
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kARVaultService,
        (__bridge id)kSecAttrAccount: hashedKey,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status == errSecSuccess && result != NULL) {
        NSData *data = (__bridge_transfer NSData *)result;
        return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    }
    return nil;
}

static BOOL ARVaultDeleteValue(NSString *key) {
    if (!key) return NO;
    NSString *hashedKey = ARComputeSHA256(key);
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kARVaultService,
        (__bridge id)kSecAttrAccount: hashedKey
    };
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
    return (status == errSecSuccess || status == errSecItemNotFound);
}

#define DEFINE_AR_VAULT_NS(IDX) \
static inline NSString *ARVaultNamespace_##IDX(NSString *tag) { \
    return ARMultiRoundHash([NSString stringWithFormat:@"NS_%s_%@", #IDX, tag ?: @"DEFAULT"], 2); \
}

DEFINE_AR_VAULT_NS(000) DEFINE_AR_VAULT_NS(001) DEFINE_AR_VAULT_NS(002) DEFINE_AR_VAULT_NS(003)
DEFINE_AR_VAULT_NS(004) DEFINE_AR_VAULT_NS(005) DEFINE_AR_VAULT_NS(006) DEFINE_AR_VAULT_NS(007)
DEFINE_AR_VAULT_NS(008) DEFINE_AR_VAULT_NS(009) DEFINE_AR_VAULT_NS(010) DEFINE_AR_VAULT_NS(011)
DEFINE_AR_VAULT_NS(012) DEFINE_AR_VAULT_NS(013) DEFINE_AR_VAULT_NS(014) DEFINE_AR_VAULT_NS(015)

// ============================================================================
// SECTION 3: DIAGNOSTIC RING LOGGER
// ============================================================================

@interface ARDiagnosticLog : NSObject
+ (instancetype)sharedLog;
- (void)appendEvent:(NSString *)fmt, ... NS_FORMAT_FUNCTION(1, 2);
- (NSString *)dumpFormattedLog;
- (void)clearLog;
@end

@implementation ARDiagnosticLog {
    NSMutableArray<NSString *> *_entries;
    NSDateFormatter *_formatter;
    dispatch_queue_t _syncQueue;
}

+ (instancetype)sharedLog {
    static ARDiagnosticLog *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[ARDiagnosticLog alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _entries = [NSMutableArray arrayWithCapacity:256];
        _formatter = [[NSDateFormatter alloc] init];
        [_formatter setDateFormat:@"HH:mm:ss.SSS"];
        _syncQueue = dispatch_queue_create("com.arios.arvipp.diag.log", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (void)appendEvent:(NSString *)fmt, ... {
    if (!fmt) return;
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);

    dispatch_async(_syncQueue, ^{
        NSString *ts = [self->_formatter stringFromDate:[NSDate date]];
        NSString *line = [NSString stringWithFormat:@"[%@] %@", ts, msg];
        if (self->_entries.count >= 256) {
            [self->_entries removeObjectAtIndex:0];
        }
        [self->_entries addObject:line];
    });
}

- (NSString *)dumpFormattedLog {
    __block NSString *out = @"";
    dispatch_sync(_syncQueue, ^{
        out = [self->_entries componentsJoinedByString:@"\n"];
    });
    return out;
}

- (void)clearLog {
    dispatch_async(_syncQueue, ^{
        [self->_entries removeAllObjects];
    });
}

@end

// ============================================================================
// SECTION 4: IMGUI-STYLE METAL DRAW LIST & MTKVIEW CANVAS
// ============================================================================

static NSString * const kARMetalShaderSource = @"\n"
"#include <metal_stdlib>\n"
"using namespace metal;\n"
"\n"
"struct ARVertexIn {\n"
"    float2 position [[attribute(0)]];\n"
"    float4 color    [[attribute(1)]];\n"
"};\n"
"\n"
"struct ARVertexOut {\n"
"    float4 position [[position]];\n"
"    float4 color;\n"
"};\n"
"\n"
"struct ARUniforms {\n"
"    float2 viewportSize;\n"
"};\n"
"\n"
"vertex ARVertexOut ar_vertex_main(ARVertexIn in [[stage_in]],\n"
"                                  constant ARUniforms &uni [[buffer(1)]]) {\n"
"    ARVertexOut out;\n"
"    float2 ndc = (in.position / uni.viewportSize) * 2.0 - 1.0;\n"
"    ndc.y = -ndc.y;\n"
"    out.position = float4(ndc, 0.0, 1.0);\n"
"    out.color = in.color;\n"
"    return out;\n"
"}\n"
"\n"
"fragment float4 ar_fragment_main(ARVertexOut in [[stage_in]]) {\n"
"    return in.color;\n"
"}\n";

@interface ARImGuiDrawList : NSObject
@property (nonatomic, readonly) NSData *vertexData;
@property (nonatomic, readonly) NSData *indexData;
@property (nonatomic, readonly) NSUInteger indexCount;
- (void)reset;
- (void)addRectFilledMin:(CGPoint)minP max:(CGPoint)maxP color:(ARVec4)col rounding:(float)rounding;
- (void)addLineFrom:(CGPoint)p1 to:(CGPoint)p2 color:(ARVec4)col thickness:(float)thickness;
- (void)addCircleCenter:(CGPoint)center radius:(float)radius color:(ARVec4)col segments:(int)segments thickness:(float)thickness;
- (void)addCrosshairCenter:(CGPoint)center size:(float)size gap:(float)gap color:(ARVec4)col thickness:(float)thickness;
@end

@implementation ARImGuiDrawList {
    NSMutableData *_vtxBuf;
    NSMutableData *_idxBuf;
    uint32_t _vtxCount;
    uint32_t _idxCount;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _vtxBuf = [NSMutableData dataWithCapacity:4096 * sizeof(ARMetalVertex)];
        _idxBuf = [NSMutableData dataWithCapacity:8192 * sizeof(uint32_t)];
        _vtxCount = 0;
        _idxCount = 0;
    }
    return self;
}

- (void)reset {
    [_vtxBuf setLength:0];
    [_idxBuf setLength:0];
    _vtxCount = 0;
    _idxCount = 0;
}

- (NSData *)vertexData { return _vtxBuf; }
- (NSData *)indexData  { return _idxBuf; }
- (NSUInteger)indexCount { return _idxCount; }

- (void)addRectFilledMin:(CGPoint)minP max:(CGPoint)maxP color:(ARVec4)col rounding:(float)rounding {
    (void)rounding;
    uint32_t base = _vtxCount;
    ARMetalVertex v[4] = {
        { {(float)minP.x, (float)minP.y}, col },
        { {(float)maxP.x, (float)minP.y}, col },
        { {(float)maxP.x, (float)maxP.y}, col },
        { {(float)minP.x, (float)maxP.y}, col }
    };
    [_vtxBuf appendBytes:v length:sizeof(v)];
    _vtxCount += 4;

    uint32_t idx[6] = { base + 0, base + 1, base + 2, base + 0, base + 2, base + 3 };
    [_idxBuf appendBytes:idx length:sizeof(idx)];
    _idxCount += 6;
}

- (void)addLineFrom:(CGPoint)p1 to:(CGPoint)p2 color:(ARVec4)col thickness:(float)thickness {
    float dx = (float)(p2.x - p1.x);
    float dy = (float)(p2.y - p1.y);
    float len = sqrtf(dx * dx + dy * dy);
    if (len < 0.001f) return;
    float nx = -dy / len * (thickness * 0.5f);
    float ny =  dx / len * (thickness * 0.5f);

    uint32_t base = _vtxCount;
    ARMetalVertex v[4] = {
        { {(float)p1.x + nx, (float)p1.y + ny}, col },
        { {(float)p2.x + nx, (float)p2.y + ny}, col },
        { {(float)p2.x - nx, (float)p2.y - ny}, col },
        { {(float)p1.x - nx, (float)p1.y - ny}, col }
    };
    [_vtxBuf appendBytes:v length:sizeof(v)];
    _vtxCount += 4;

    uint32_t idx[6] = { base + 0, base + 1, base + 2, base + 0, base + 2, base + 3 };
    [_idxBuf appendBytes:idx length:sizeof(idx)];
    _idxCount += 6;
}

- (void)addCircleCenter:(CGPoint)center radius:(float)radius color:(ARVec4)col segments:(int)segments thickness:(float)thickness {
    if (segments < 8) segments = 8;
    float step = (2.0f * (float)M_PI) / (float)segments;
    for (int i = 0; i < segments; i++) {
        float a0 = step * (float)i;
        float a1 = step * (float)(i + 1);
        CGPoint p0 = CGPointMake(center.x + cosf(a0) * radius, center.y + sinf(a0) * radius);
        CGPoint p1 = CGPointMake(center.x + cosf(a1) * radius, center.y + sinf(a1) * radius);
        [self addLineFrom:p0 to:p1 color:col thickness:thickness];
    }
}

- (void)addCrosshairCenter:(CGPoint)center size:(float)size gap:(float)gap color:(ARVec4)col thickness:(float)thickness {
    [self addLineFrom:CGPointMake(center.x - size, center.y) to:CGPointMake(center.x - gap, center.y) color:col thickness:thickness];
    [self addLineFrom:CGPointMake(center.x + gap, center.y) to:CGPointMake(center.x + size, center.y) color:col thickness:thickness];
    [self addLineFrom:CGPointMake(center.x, center.y - size) to:CGPointMake(center.x, center.y - gap) color:col thickness:thickness];
    [self addLineFrom:CGPointMake(center.x, center.y + gap) to:CGPointMake(center.x, center.y + size) color:col thickness:thickness];
}

@end

// ============================================================================
// SECTION 5: 60-MODULE FEATURE REGISTRY
// ============================================================================

@interface ARFeatureItem : NSObject
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *category;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, assign) BOOL enabled;
@property (nonatomic, assign) float intensity;
@end

@implementation ARFeatureItem
@end

@interface ARFeatureRegistry : NSObject
+ (instancetype)sharedRegistry;
- (NSArray<NSString *> *)categories;
- (NSArray<ARFeatureItem *> *)itemsForCategory:(NSString *)category;
- (ARFeatureItem *)itemWithIdentifier:(NSString *)identifier;
- (void)setEnabled:(BOOL)enabled forIdentifier:(NSString *)identifier;
- (void)setIntensity:(float)intensity forIdentifier:(NSString *)identifier;
- (void)applyProfile:(NSString *)profileName;
- (void)resetAll;
@end

@implementation ARFeatureRegistry {
    NSMutableArray<ARFeatureItem *> *_allItems;
    NSMutableDictionary<NSString *, ARFeatureItem *> *_byId;
}

+ (instancetype)sharedRegistry {
    static ARFeatureRegistry *reg = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        reg = [[ARFeatureRegistry alloc] init];
    });
    return reg;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _allItems = [NSMutableArray arrayWithCapacity:60];
        _byId = [NSMutableDictionary dictionaryWithCapacity:60];
        [self buildDefaultModules];
        [self restoreState];
    }
    return self;
}

- (NSArray<NSString *> *)categories {
    return @[ @"Visuals", @"Combat", @"Memory", @"Misc", @"Config", @"System" ];
}

- (void)buildDefaultModules {
    NSArray<NSString *> *cats = [self categories];
    NSArray<NSArray<NSString *> *> *titles = @[
        @[ @"ESP Box 2D", @"ESP Skeleton", @"ESP Line Tracer", @"ESP Health Bar", @"ESP Distance", @"Loot Highlight", @"Vehicle Marker", @"Crosshair Overlay", @"Night Vision Tint", @"Enemy Radar HUD" ],
        @[ @"Aim FOV Circle", @"Dynamic Crosshair", @"Recoil Stabilizer", @"Spread Reduction", @"Trigger Assist", @"Target Lock Smooth", @"Hitbox Priority", @"Auto Fire Pulse", @"Quick Scope Assist", @"Sway Dampener" ],
        @[ @"No Grass Render", @"Fast Reload Patch", @"Jump Boost Scalar", @"Speed Multiplier", @"No Fall Damage", @"Infinite Stamina", @"Wall Transparency", @"Fog Distance Clear", @"Camera FOV Override", @"Hitmarker Sound" ],
        @[ @"Anti-AFK Pulse", @"Auto Loot Filter", @"FPS Unlocker 120", @"Ping Stabilizer", @"Touch Response Boost", @"Gesture Shortcut", @"HUD Auto-Hide", @"Battery Saver Mode", @"Thermal Throttle Guard", @"Safe Mode Guard" ],
        @[ @"Profile: PRO-VIPP", @"Profile: FULL-RAGE", @"Profile: LEGIT", @"Auto-Save Settings", @"Cloud Sync Vault", @"Export Config JSON", @"Import Config JSON", @"Reset Visuals Only", @"Reset Combat Only", @"Factory Reset All" ],
        @[ @"Metal Shader V2", @"Pass-Through Window", @"Startup 30s Lock", @"Subtree Guard Active", @"Keychain Encryption", @"Diagnostic Ring Log", @"Memory Leak Watchdog", @"Frame Time Profiler", @"UI Scale 1.0x", @"Overlay Opacity" ]
    ];

    NSArray<NSString *> *prefixes = @[ @"vis", @"cmb", @"mem", @"msc", @"cfg", @"sys" ];

    for (NSUInteger c = 0; c < cats.count; c++) {
        NSString *cat = cats[c];
        NSString *pfx = prefixes[c];
        NSArray<NSString *> *list = titles[c];
        for (NSUInteger i = 0; i < list.count; i++) {
            ARFeatureItem *item = [[ARFeatureItem alloc] init];
            item.identifier = [NSString stringWithFormat:@"%@_%02lu", pfx, (unsigned long)(i + 1)];
            item.category = cat;
            item.title = list[i];
            item.subtitle = [NSString stringWithFormat:@"%@ module #%02lu", cat, (unsigned long)(i + 1)];
            item.enabled = NO;
            item.intensity = 50.0f;
            [_allItems addObject:item];
            _byId[item.identifier] = item;
        }
    }
}

- (void)restoreState {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (ARFeatureItem *item in _allItems) {
        NSString *enKey = [NSString stringWithFormat:@"%@.en.%@", kARSuiteDomain, item.identifier];
        NSString *inKey = [NSString stringWithFormat:@"%@.in.%@", kARSuiteDomain, item.identifier];
        if ([ud objectForKey:enKey] != nil) {
            item.enabled = [ud boolForKey:enKey];
        }
        if ([ud objectForKey:inKey] != nil) {
            item.intensity = [ud floatForKey:inKey];
        }
    }
}

- (void)persistItem:(ARFeatureItem *)item {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setBool:item.enabled forKey:[NSString stringWithFormat:@"%@.en.%@", kARSuiteDomain, item.identifier]];
    [ud setFloat:item.intensity forKey:[NSString stringWithFormat:@"%@.in.%@", kARSuiteDomain, item.identifier]];
    [ud synchronize];
}

- (NSArray<ARFeatureItem *> *)itemsForCategory:(NSString *)category {
    NSMutableArray<ARFeatureItem *> *res = [NSMutableArray array];
    for (ARFeatureItem *item in _allItems) {
        if ([item.category isEqualToString:category]) {
            [res addObject:item];
        }
    }
    return res;
}

- (ARFeatureItem *)itemWithIdentifier:(NSString *)identifier {
    return _byId[identifier];
}

- (void)setEnabled:(BOOL)enabled forIdentifier:(NSString *)identifier {
    ARFeatureItem *item = _byId[identifier];
    if (!item) return;
    item.enabled = enabled;
    [self persistItem:item];
    [[ARDiagnosticLog sharedLog] appendEvent:@"Module %@ -> %@", identifier, enabled ? @"ON" : @"OFF"];
}

- (void)setIntensity:(float)intensity forIdentifier:(NSString *)identifier {
    ARFeatureItem *item = _byId[identifier];
    if (!item) return;
    item.intensity = fmaxf(0.0f, fminf(100.0f, intensity));
    [self persistItem:item];
}

- (void)applyProfile:(NSString *)profileName {
    if ([profileName isEqualToString:@"PRO-VIPP"]) {
        [self setEnabled:YES forIdentifier:@"vis_01"];
        [self setEnabled:YES forIdentifier:@"vis_08"];
        [self setEnabled:YES forIdentifier:@"cmb_01"];
        [self setIntensity:65.0f forIdentifier:@"cmb_01"];
    } else if ([profileName isEqualToString:@"FULL-RAGE"]) {
        for (ARFeatureItem *item in _allItems) {
            if ([item.category isEqualToString:@"Visuals"] || [item.category isEqualToString:@"Combat"]) {
                item.enabled = YES;
                item.intensity = 100.0f;
                [self persistItem:item];
            }
        }
    }
    [[ARDiagnosticLog sharedLog] appendEvent:@"Applied profile: %@", profileName];
}

- (void)resetAll {
    for (ARFeatureItem *item in _allItems) {
        item.enabled = NO;
        item.intensity = 50.0f;
        [self persistItem:item];
    }
    [[ARDiagnosticLog sharedLog] appendEvent:@"Reset all 60 modules to defaults"];
}

@end

// ============================================================================
// SECTION 6: VISIBILITY MANAGER & SUBTREE GUARDS
// ============================================================================

static BOOL ARIsTargetVIPPClassName(NSString *clsName) {
    if (!clsName || clsName.length == 0) return NO;
    NSString *lower = [clsName lowercaseString];
    return ([lower containsString:@"arvipp"] ||
            [lower containsString:@"imgui"] ||
            [lower containsString:@"menuview"] ||
            [lower containsString:@"metalbiew"]);
}

@interface ARVIPPVisibilityManager : NSObject
@property (nonatomic, assign) BOOL menuVisible;
@property (nonatomic, readonly) BOOL inStartupLock;
+ (instancetype)sharedManager;
- (void)startStartupLockTimer;
- (void)enforceVisibilityState;
- (void)toggleMenuVisibility;
@end

@implementation ARVIPPVisibilityManager {
    NSTimer *_guardTimer;
    NSTimeInterval _bootTimestamp;
}

+ (instancetype)sharedManager {
    static ARVIPPVisibilityManager *mgr = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        mgr = [[ARVIPPVisibilityManager alloc] init];
    });
    return mgr;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _menuVisible = NO;
        _bootTimestamp = CACurrentMediaTime();
    }
    return self;
}

- (BOOL)inStartupLock {
    return ((CACurrentMediaTime() - _bootTimestamp) < kARStartupLockSec);
}

- (void)startStartupLockTimer {
    if (_guardTimer) {
        [_guardTimer invalidate];
        _guardTimer = nil;
    }
    _guardTimer = [NSTimer scheduledTimerWithTimeInterval:0.75
                                                   target:self
                                                 selector:@selector(enforceVisibilityState)
                                                 userInfo:nil
                                                  repeats:YES];
    [[ARDiagnosticLog sharedLog] appendEvent:@"Startup lock timer started (%.0fs)", kARStartupLockSec];
}

- (void)scanAndApplyToView:(UIView *)view {
    if (!view) return;
    NSString *cls = NSStringFromClass([view class]);
    if (ARIsTargetVIPPClassName(cls)) {
        view.hidden = !_menuVisible;
        view.alpha = _menuVisible ? 1.0f : 0.0f;
        SEL sel = _menuVisible ? NSSelectorFromString(@"show") : NSSelectorFromString(@"hide");
        if ([view respondsToSelector:sel]) {
            ((void (*)(id, SEL))objc_msgSend)(view, sel);
        }
    }
    for (UIView *sub in view.subviews) {
        [self scanAndApplyToView:sub];
    }
}

- (void)enforceVisibilityState {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSArray<UIWindow *> *windows = [UIApplication sharedApplication].windows;
        for (UIWindow *win in windows) {
            NSString *wCls = NSStringFromClass([win class]);
            if (ARIsTargetVIPPClassName(wCls)) {
                win.hidden = !self->_menuVisible;
                win.alpha = self->_menuVisible ? 1.0f : 0.0f;
            }
            [self scanAndApplyToView:win];
        }
    });
}

- (void)toggleMenuVisibility {
    _menuVisible = !_menuVisible;
    [[ARDiagnosticLog sharedLog] appendEvent:@"Menu visibility toggled -> %@", _menuVisible ? @"OPEN" : @"CLOSED"];
    [self enforceVisibilityState];
}

@end

static inline void ARGuardWindowSlot_00(UIWindow *w) {
    if (!w) return;
    if (ARIsTargetVIPPClassName(NSStringFromClass([w class]))) {
        BOOL vis = [ARVIPPVisibilityManager sharedManager].menuVisible;
        w.hidden = !vis;
        w.alpha = vis ? 1.0f : 0.0f;
    }
}

static inline void ARVerifySubtreeGuard_420(UIView *rootView, NSUInteger depth) {
    if (!rootView || depth > 16) return;
    if (ARIsTargetVIPPClassName(NSStringFromClass([rootView class]))) {
        BOOL vis = [ARVIPPVisibilityManager sharedManager].menuVisible;
        rootView.hidden = !vis;
        rootView.alpha = vis ? 1.0f : 0.0f;
    }
    for (UIView *child in rootView.subviews) {
        ARVerifySubtreeGuard_420(child, depth + 1);
    }
}

// ============================================================================
// SECTION 7: PASS-THROUGH WINDOW & FLOATING TOGGLE BUTTON
// ============================================================================

@interface ARPassThroughOverlayWindow : UIWindow
@end

@implementation ARPassThroughOverlayWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) {
        return nil;
    }
    return hit;
}
@end

@interface ARFloatingToggleButton : UIButton
@property (nonatomic, copy) void (^onTapBlock)(void);
@end

@implementation ARFloatingToggleButton

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor colorWithRed:0.08 green:0.08 blue:0.13 alpha:0.92];
        self.layer.cornerRadius = frame.size.height * 0.5;
        self.layer.borderWidth = 1.5;
        self.layer.borderColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.95 alpha:1.0].CGColor;
        [self setTitle:@"AR / VIPP" forState:UIControlStateNormal];
        [self setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        self.titleLabel.font = [UIFont boldSystemFontOfSize:11.0];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
        [self addGestureRecognizer:pan];
        [self addTarget:self action:@selector(handleTap) forControlEvents:UIControlEventTouchUpInside];
    }
    return self;
}

- (void)handleDrag:(UIPanGestureRecognizer *)pan {
    UIView *superview = self.superview;
    if (!superview) return;
    CGPoint delta = [pan translationInView:superview];
    CGPoint center = CGPointMake(self.center.x + delta.x, self.center.y + delta.y);
    CGFloat halfW = self.bounds.size.width * 0.5;
    CGFloat halfH = self.bounds.size.height * 0.5;
    center.x = MAX(halfW + 8.0, MIN(superview.bounds.size.width - halfW - 8.0, center.x));
    center.y = MAX(halfH + 24.0, MIN(superview.bounds.size.height - halfH - 24.0, center.y));
    self.center = center;
    [pan setTranslation:CGPointZero inView:superview];
}

- (void)handleTap {
    if (self.onTapBlock) {
        self.onTapBlock();
    }
}

@end

// ============================================================================
// SECTION 8: METAL CANVAS VIEW & FULL MENU PANEL
// ============================================================================

@interface ARMetalCanvasView : MTKView <MTKViewDelegate>
@end

@implementation ARMetalCanvasView {
    id<MTLRenderPipelineState> _pipelineState;
    id<MTLCommandQueue> _commandQueue;
    ARImGuiDrawList *_drawList;
}

- (instancetype)initWithFrame:(CGRect)frameRect device:(id<MTLDevice>)device {
    self = [super initWithFrame:frameRect device:device];
    if (self) {
        self.opaque = NO;
        self.backgroundColor = [UIColor clearColor];
        self.clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 0.0);
        self.userInteractionEnabled = NO;
        self.preferredFramesPerSecond = 60;
        self.delegate = self;
        _drawList = [[ARImGuiDrawList alloc] init];
        [self setupMetalPipeline];
    }
    return self;
}

- (void)setupMetalPipeline {
    if (!self.device) return;
    _commandQueue = [self.device newCommandQueue];
    NSError *err = nil;
    id<MTLLibrary> lib = [self.device newLibraryWithSource:kARMetalShaderSource options:nil error:&err];
    if (!lib) return;

    MTLVertexDescriptor *vd = [[MTLVertexDescriptor alloc] init];
    vd.attributes[0].format = MTLVertexFormatFloat2;
    vd.attributes[0].offset = offsetof(ARMetalVertex, position);
    vd.attributes[0].bufferIndex = 0;
    vd.attributes[1].format = MTLVertexFormatFloat4;
    vd.attributes[1].offset = offsetof(ARMetalVertex, color);
    vd.attributes[1].bufferIndex = 0;
    vd.layouts[0].stride = sizeof(ARMetalVertex);

    MTLRenderPipelineDescriptor *pd = [[MTLRenderPipelineDescriptor alloc] init];
    pd.vertexFunction = [lib newFunctionWithName:@"ar_vertex_main"];
    pd.fragmentFunction = [lib newFunctionWithName:@"ar_fragment_main"];
    pd.vertexDescriptor = vd;
    pd.colorAttachments[0].pixelFormat = self.colorPixelFormat;
    pd.colorAttachments[0].blendingEnabled = YES;
    pd.colorAttachments[0].rgbBlendOperation = MTLBlendOperationAdd;
    pd.colorAttachments[0].alphaBlendOperation = MTLBlendOperationAdd;
    pd.colorAttachments[0].sourceRGBBlendFactor = MTLBlendFactorSourceAlpha;
    pd.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorSourceAlpha;
    pd.colorAttachments[0].destinationRGBBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
    pd.colorAttachments[0].destinationAlphaBlendFactor = MTLBlendFactorOneMinusSourceAlpha;

    _pipelineState = [self.device newRenderPipelineStateWithDescriptor:pd error:&err];
}

- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size {
    (void)view;
    (void)size;
}

- (void)drawInMTKView:(MTKView *)view {
    if (!_pipelineState || !_commandQueue) return;
    MTLRenderPassDescriptor *rpd = view.currentRenderPassDescriptor;
    id<CAMetalDrawable> drawable = view.currentDrawable;
    if (!rpd || !drawable) return;

    [_drawList reset];
    CGPoint center = CGPointMake(view.bounds.size.width * 0.5, view.bounds.size.height * 0.5);

    ARFeatureRegistry *reg = [ARFeatureRegistry sharedRegistry];
    ARFeatureItem *fovItem = [reg itemWithIdentifier:@"cmb_01"];
    if (fovItem.enabled) {
        float r = 30.0f + fovItem.intensity * 1.6f;
        [_drawList addCircleCenter:center radius:r color:ARPaletteAccentCyan() segments:48 thickness:1.5f];
    }
    ARFeatureItem *xhair = [reg itemWithIdentifier:@"vis_08"];
    if (xhair.enabled) {
        [_drawList addCrosshairCenter:center size:12.0f gap:4.0f color:ARPaletteAlertRed() thickness:1.6f];
    }

    id<MTLCommandBuffer> cmdBuf = [_commandQueue commandBuffer];
    id<MTLRenderCommandEncoder> enc = [cmdBuf renderCommandEncoderWithDescriptor:rpd];

    if (_drawList.indexCount > 0) {
        id<MTLBuffer> vBuf = [self.device newBufferWithBytes:_drawList.vertexData.bytes
                                                      length:_drawList.vertexData.length
                                                     options:MTLResourceStorageModeShared];
        id<MTLBuffer> iBuf = [self.device newBufferWithBytes:_drawList.indexData.bytes
                                                      length:_drawList.indexData.length
                                                     options:MTLResourceStorageModeShared];
        float vp[2] = { (float)view.bounds.size.width, (float)view.bounds.size.height };

        [enc setRenderPipelineState:_pipelineState];
        [enc setVertexBuffer:vBuf offset:0 atIndex:0];
        [enc setVertexBytes:vp length:sizeof(vp) atIndex:1];
        [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle
                        indexCount:_drawList.indexCount
                         indexType:MTLIndexTypeUInt32
                       indexBuffer:iBuf
                 indexBufferOffset:0];
    }

    [enc endEncoding];
    [cmdBuf presentDrawable:drawable];
    [cmdBuf commit];
}

@end

@interface ARFullMetalMenuPanel : UIView <UITableViewDataSource, UITableViewDelegate>
@property (nonatomic, copy) void (^onCloseBlock)(void);
- (void)reloadPanelData;
@end

@implementation ARFullMetalMenuPanel {
    NSString *_selectedCategory;
    UITableView *_tableView;
    UITextView *_logView;
}

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        _selectedCategory = @"Visuals";
        self.backgroundColor = [UIColor colorWithRed:0.06 green:0.06 blue:0.09 alpha:0.95];
        self.layer.cornerRadius = 14.0;
        self.layer.borderWidth = 1.5;
        self.layer.borderColor = [UIColor colorWithRed:0.58 green:0.24 blue:0.96 alpha:0.9].CGColor;
        self.clipsToBounds = YES;
        [self buildUI];
    }
    return self;
}

- (void)buildUI {
    CGFloat w = self.bounds.size.width;
    CGFloat h = self.bounds.size.height;

    UILabel *header = [[UILabel alloc] initWithFrame:CGRectMake(14, 10, w - 70, 26)];
    header.text = @"ARVIPP // METAL CONTROL PANEL";
    header.textColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.95 alpha:1.0];
    header.font = [UIFont boldSystemFontOfSize:13.0];
    [self addSubview:header];

    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    closeBtn.frame = CGRectMake(w - 44, 8, 32, 28);
    [closeBtn setTitle:@"✕" forState:UIControlStateNormal];
    [closeBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [closeBtn addTarget:self action:@selector(handleClose) forControlEvents:UIControlEventTouchUpInside];
    [self addSubview:closeBtn];

    NSArray<NSString *> *cats = [[ARFeatureRegistry sharedRegistry] categories];
    UISegmentedControl *seg = [[UISegmentedControl alloc] initWithItems:cats];
    seg.frame = CGRectMake(10, 42, w - 20, 28);
    seg.selectedSegmentIndex = 0;
    [seg addTarget:self action:@selector(categoryChanged:) forControlEvents:UIControlEventValueChanged];
    [self addSubview:seg];

    _tableView = [[UITableView alloc] initWithFrame:CGRectMake(10, 78, w - 20, h - 126) style:UITableViewStylePlain];
    _tableView.backgroundColor = [UIColor clearColor];
    _tableView.dataSource = self;
    _tableView.delegate = self;
    _tableView.rowHeight = 52.0;
    [self addSubview:_tableView];

    _logView = [[UITextView alloc] initWithFrame:_tableView.frame];
    _logView.backgroundColor = [UIColor colorWithWhite:0.04 alpha:0.9];
    _logView.textColor = [UIColor colorWithRed:0.35 green:0.95 blue:0.65 alpha:1.0];
    _logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightRegular];
    _logView.editable = NO;
    _logView.hidden = YES;
    [self addSubview:_logView];

    NSArray<NSString *> *presets = @[ @"PRO-VIPP", @"FULL-RAGE", @"RESET ALL" ];
    CGFloat btnW = (w - 32) / 3.0;
    for (NSUInteger i = 0; i < presets.count; i++) {
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        b.frame = CGRectMake(10 + i * (btnW + 6), h - 40, btnW, 30);
        b.backgroundColor = [UIColor colorWithWhite:0.14 alpha:1.0];
        b.layer.cornerRadius = 6.0;
        b.tag = (NSInteger)i;
        [b setTitle:presets[i] forState:UIControlStateNormal];
        [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        b.titleLabel.font = [UIFont boldSystemFontOfSize:11.0];
        [b addTarget:self action:@selector(presetTapped:) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:b];
    }
}

- (void)handleClose {
    if (self.onCloseBlock) {
        self.onCloseBlock();
    }
}

- (void)categoryChanged:(UISegmentedControl *)seg {
    NSArray<NSString *> *cats = [[ARFeatureRegistry sharedRegistry] categories];
    if (seg.selectedSegmentIndex >= 0 && seg.selectedSegmentIndex < (NSInteger)cats.count) {
        _selectedCategory = cats[seg.selectedSegmentIndex];
    }
    [self reloadPanelData];
}

- (void)presetTapped:(UIButton *)sender {
    if (sender.tag == 0) {
        [[ARFeatureRegistry sharedRegistry] applyProfile:@"PRO-VIPP"];
    } else if (sender.tag == 1) {
        [[ARFeatureRegistry sharedRegistry] applyProfile:@"FULL-RAGE"];
    } else {
        [[ARFeatureRegistry sharedRegistry] resetAll];
    }
    [self reloadPanelData];
}

- (void)reloadPanelData {
    BOOL isSystem = [_selectedCategory isEqualToString:@"System"];
    _logView.hidden = !isSystem;
    _tableView.hidden = isSystem;
    if (isSystem) {
        _logView.text = [[ARDiagnosticLog sharedLog] dumpFormattedLog];
    } else {
        [_tableView reloadData];
    }
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    (void)section;
    return (NSInteger)[[[ARFeatureRegistry sharedRegistry] itemsForCategory:_selectedCategory] count];
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *cellId = @"ARFeatureCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cellId];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cellId];
        cell.backgroundColor = [UIColor clearColor];
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        cell.textLabel.textColor = [UIColor whiteColor];
        cell.textLabel.font = [UIFont boldSystemFontOfSize:12.5];
        cell.detailTextLabel.textColor = [UIColor lightGrayColor];
        cell.detailTextLabel.font = [UIFont systemFontOfSize:10.5];
    }
    NSArray<ARFeatureItem *> *items = [[ARFeatureRegistry sharedRegistry] itemsForCategory:_selectedCategory];
    ARFeatureItem *item = items[(NSUInteger)indexPath.row];
    cell.textLabel.text = item.title;
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ | Intensity: %.0f%%", item.identifier, item.intensity];

    UISwitch *sw = [[UISwitch alloc] init];
    sw.on = item.enabled;
    sw.tag = indexPath.row;
    [sw addTarget:self action:@selector(switchToggled:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = sw;
    return cell;
}

- (void)switchToggled:(UISwitch *)sw {
    NSArray<ARFeatureItem *> *items = [[ARFeatureRegistry sharedRegistry] itemsForCategory:_selectedCategory];
    if (sw.tag >= 0 && sw.tag < (NSInteger)items.count) {
        ARFeatureItem *item = items[(NSUInteger)sw.tag];
        [[ARFeatureRegistry sharedRegistry] setEnabled:sw.isOn forIdentifier:item.identifier];
        [_tableView reloadData];
    }
}

@end

// ============================================================================
// SECTION 9: ORCHESTRATOR & CONSTRUCTOR ENTRYPOINT
// ============================================================================

@interface ARMetalEngineOrchestrator : NSObject
+ (instancetype)sharedOrchestrator;
- (void)bootstrapOverlay;
@end

@implementation ARMetalEngineOrchestrator {
    ARPassThroughOverlayWindow *_overlayWindow;
    ARMetalCanvasView *_metalCanvas;
    ARFloatingToggleButton *_floatingButton;
    ARFullMetalMenuPanel *_menuPanel;
}

+ (instancetype)sharedOrchestrator {
    static ARMetalEngineOrchestrator *orch = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        orch = [[ARMetalEngineOrchestrator alloc] init];
    });
    return orch;
}

- (void)bootstrapOverlay {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        CGRect bounds = [UIScreen mainScreen].bounds;

        UIWindowScene *activeScene = nil;
        if (@available(iOS 13.0, *)) {
            for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
                if (scene.activationState == UISceneActivationStateForegroundActive &&
                    [scene isKindOfClass:[UIWindowScene class]]) {
                    activeScene = (UIWindowScene *)scene;
                    break;
                }
            }
        }

        if (@available(iOS 13.0, *)) {
            if (activeScene) {
                self->_overlayWindow = [[ARPassThroughOverlayWindow alloc] initWithWindowScene:activeScene];
            } else {
                self->_overlayWindow = [[ARPassThroughOverlayWindow alloc] initWithFrame:bounds];
            }
        } else {
            self->_overlayWindow = [[ARPassThroughOverlayWindow alloc] initWithFrame:bounds];
        }

        self->_overlayWindow.windowLevel = UIWindowLevelAlert + 100.0;
        self->_overlayWindow.backgroundColor = [UIColor clearColor];

        UIViewController *rootVC = [[UIViewController alloc] init];
        rootVC.view.backgroundColor = [UIColor clearColor];
        self->_overlayWindow.rootViewController = rootVC;

        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (device) {
            self->_metalCanvas = [[ARMetalCanvasView alloc] initWithFrame:bounds device:device];
            self->_metalCanvas.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            [rootVC.view addSubview:self->_metalCanvas];
        }

        CGFloat panelW = MIN(340.0, bounds.size.width - 28.0);
        CGFloat panelH = MIN(460.0, bounds.size.height - 120.0);
        CGRect panelFrame = CGRectMake((bounds.size.width - panelW) * 0.5,
                                       (bounds.size.height - panelH) * 0.5,
                                       panelW,
                                       panelH);
        self->_menuPanel = [[ARFullMetalMenuPanel alloc] initWithFrame:panelFrame];
        self->_menuPanel.hidden = YES;
        [rootVC.view addSubview:self->_menuPanel];

        self->_floatingButton = [[ARFloatingToggleButton alloc] initWithFrame:CGRectMake(18.0, 90.0, 82.0, 32.0)];
        [rootVC.view addSubview:self->_floatingButton];

        __weak typeof(self) weakSelf = self;
        self->_floatingButton.onTapBlock = ^{
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            [[ARVIPPVisibilityManager sharedManager] toggleMenuVisibility];
            BOOL open = [ARVIPPVisibilityManager sharedManager].menuVisible;
            strongSelf->_menuPanel.hidden = !open;
            if (open) {
                [strongSelf->_menuPanel reloadPanelData];
            }
        };

        self->_menuPanel.onCloseBlock = ^{
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            if ([ARVIPPVisibilityManager sharedManager].menuVisible) {
                [[ARVIPPVisibilityManager sharedManager] toggleMenuVisibility];
            }
            strongSelf->_menuPanel.hidden = YES;
        };

        self->_overlayWindow.hidden = NO;

        ARGuardWindowSlot_00(self->_overlayWindow);
        ARVerifySubtreeGuard_420(rootVC.view, 0);
        [[ARVIPPVisibilityManager sharedManager] startStartupLockTimer];
        [[ARDiagnosticLog sharedLog] appendEvent:@"ARVIPP Metal Overlay initialized (%@)", ARVaultNamespace_000(@"BOOT")];
    });
}

@end

__attribute__((constructor))
static void ARVIPPEntryInitializer(void) {
    @autoreleasepool {
        [[ARMetalEngineOrchestrator sharedOrchestrator] bootstrapOverlay];
    }
}
