"""
Ground-truth DEX for the code-pattern engine (E2).

A benign/vulnerable pair, following the same Ghera-style design as the crypto
fixtures: a vulnerable WebView-hosting class that enables JavaScript and adds a
bridge, and a hardened one that uses the same APIs safely (JavaScript left off,
no interface, file access turned off). The hardened class is what proves the
engine is testing argument values, not just the presence of an API — a detector
that fired on `setJavaScriptEnabled` regardless of its argument would flag both.
"""
from __future__ import annotations

from .dex_builder import ACC_PUBLIC, DexBuilder

STRING = "Ljava/lang/String;"
BOOL = "Z"
INT = "I"
WEBVIEW = "Landroid/webkit/WebView;"
WEBSETTINGS = "Landroid/webkit/WebSettings;"
WEBVIEWCLIENT = "Landroid/webkit/WebViewClient;"
SSL_ERROR_HANDLER = "Landroid/webkit/SslErrorHandler;"
SSL_ERROR = "Landroid/net/http/SslError;"
OBJECT = "Ljava/lang/Object;"
CONTEXT = "Landroid/content/Context;"
SHARED_PREFS = "Landroid/content/SharedPreferences;"
RUNTIME = "Ljava/lang/Runtime;"
PROCESS = "Ljava/lang/Process;"

APP_PACKAGE = "com.example.browser"
VULN_WEBVIEW = "Lcom/example/browser/BrowserActivity;"
SAFE_WEBVIEW = "Lcom/example/browser/SafeBrowserActivity;"
SSL_CLIENT = "Lcom/example/browser/InsecureWebViewClient;"
SAFE_SSL_CLIENT = "Lcom/example/browser/SafeWebViewClient;"
PREFS_CLASS = "Lcom/example/browser/Store;"
EXEC_CLASS = "Lcom/example/browser/RootCheck;"
SDK_WEBVIEW = "Lcom/appsflyer/internal/AdView;"

# rule_id -> the owning class or method, and the expected severity.
PATTERN_GROUND_TRUTH = {
    "W01_JS_ENABLED_WITH_BRIDGE": (VULN_WEBVIEW, "HIGH"),
    "W02_FILE_ACCESS_WITH_JS": (VULN_WEBVIEW, "MEDIUM"),
    "W03_IGNORE_SSL_ERRORS": (SSL_CLIENT, "HIGH"),
    "W04_DEBUG_WEBVIEW_ENABLED": (VULN_WEBVIEW, "LOW"),
    "P01_WORLD_READABLE_PREFS": (PREFS_CLASS, "HIGH"),
    "P03_RUNTIME_EXEC": (EXEC_CLASS, "MEDIUM"),
}


def _ctor(cls_builder, descriptor):
    m = cls_builder.add_method("<init>", "()V", access=ACC_PUBLIC)
    m.invoke_direct(OBJECT, "<init>", "()V", [0])
    m.return_void()


def _vulnerable_webview(dex: DexBuilder) -> None:
    """
    JavaScript on, a JS bridge added, file access on, debugging on — all in one
    class, which is why the WebView rules are class-scoped.
    """
    c = dex.add_class(VULN_WEBVIEW, source_file="BrowserActivity.java")
    _ctor(c, VULN_WEBVIEW)
    m = c.add_method("configure", f"({WEBVIEW}{WEBSETTINGS}{OBJECT})V", access=ACC_PUBLIC, locals_=4)
    # p1 = WebView, p2 = WebSettings, p3 = bridge object (params land in high regs)
    # setJavaScriptEnabled(true)
    m.const4(0, 1)
    m.invoke_virtual(WEBSETTINGS, "setJavaScriptEnabled", f"({BOOL})V", [m.param_reg(1), 0])
    # setAllowUniversalAccessFromFileURLs(true)
    m.const4(0, 1)
    m.invoke_virtual(WEBSETTINGS, "setAllowUniversalAccessFromFileURLs", f"({BOOL})V", [m.param_reg(1), 0])
    # addJavascriptInterface(obj, "Android")
    m.const_string(1, "Android")
    m.invoke_virtual(WEBVIEW, "addJavascriptInterface", f"({OBJECT}{STRING})V",
                     [m.param_reg(0), m.param_reg(2), 1])
    # setWebContentsDebuggingEnabled(true)  — static on WebView
    m.const4(0, 1)
    m.invoke_virtual(WEBVIEW, "setWebContentsDebuggingEnabled", f"({BOOL})V", [m.param_reg(0), 0])
    m.return_void()


def _safe_webview(dex: DexBuilder) -> None:
    """
    The benign twin: the same APIs, safe arguments. JavaScript explicitly off,
    file access off, no bridge. No rule may fire here.
    """
    c = dex.add_class(SAFE_WEBVIEW, source_file="SafeBrowserActivity.java")
    _ctor(c, SAFE_WEBVIEW)
    m = c.add_method("configure", f"({WEBVIEW}{WEBSETTINGS})V", access=ACC_PUBLIC, locals_=2)
    m.const4(0, 0)
    m.invoke_virtual(WEBSETTINGS, "setJavaScriptEnabled", f"({BOOL})V", [m.param_reg(1), 0])
    m.const4(0, 0)
    m.invoke_virtual(WEBSETTINGS, "setAllowUniversalAccessFromFileURLs", f"({BOOL})V", [m.param_reg(1), 0])
    m.return_void()


def _insecure_ssl_client(dex: DexBuilder) -> None:
    """A WebViewClient that overrides onReceivedSslError with an empty body."""
    c = dex.add_class(SSL_CLIENT, super_=WEBVIEWCLIENT, source_file="InsecureWebViewClient.java")
    _ctor(c, SSL_CLIENT)
    m = c.add_method("onReceivedSslError", f"({WEBVIEW}{SSL_ERROR_HANDLER}{SSL_ERROR})V",
                     access=ACC_PUBLIC, locals_=0)
    m.return_void()                      # does nothing: no cancel(), no logic


def _safe_ssl_client(dex: DexBuilder) -> None:
    """The benign twin: extends WebViewClient but does not override the error handler."""
    c = dex.add_class(SAFE_SSL_CLIENT, super_=WEBVIEWCLIENT, source_file="SafeWebViewClient.java")
    _ctor(c, SAFE_SSL_CLIENT)
    m = c.add_method("onPageFinished", f"({WEBVIEW}{STRING})V", access=ACC_PUBLIC, locals_=0)
    m.return_void()


def _world_readable_prefs(dex: DexBuilder) -> None:
    """getSharedPreferences(name, MODE_WORLD_READABLE)."""
    c = dex.add_class(PREFS_CLASS, source_file="Store.java")
    _ctor(c, PREFS_CLASS)
    m = c.add_method("open", f"({CONTEXT}){SHARED_PREFS}", access=ACC_PUBLIC, locals_=3)
    m.const_string(0, "prefs")
    m.const4(1, 1)                       # MODE_WORLD_READABLE
    m.invoke_virtual(CONTEXT, "getSharedPreferences", f"({STRING}{INT}){SHARED_PREFS}",
                     [m.param_reg(0), 0, 1])
    m.move_result_object(2)
    m.return_object(2)


def _runtime_exec(dex: DexBuilder) -> None:
    """Runtime.getRuntime().exec("su") — the classic root check."""
    c = dex.add_class(EXEC_CLASS, source_file="RootCheck.java")
    _ctor(c, EXEC_CLASS)
    m = c.add_method("check", f"(){PROCESS}", access=ACC_PUBLIC, locals_=2)
    m.invoke_static(RUNTIME, "getRuntime", f"(){RUNTIME}", [])
    m.move_result_object(0)
    m.const_string(1, "su")
    m.invoke_virtual(RUNTIME, "exec", f"({STRING}){PROCESS}", [0, 1])
    m.move_result_object(0)
    m.return_object(0)


def _sdk_webview(dex: DexBuilder) -> None:
    """
    The same W01 pattern inside a bundled SDK. W01 is app_code_only, so it must
    NOT be reported here — this proves the attribution gate works.
    """
    c = dex.add_class(SDK_WEBVIEW, source_file="AdView.java")
    _ctor(c, SDK_WEBVIEW)
    m = c.add_method("render", f"({WEBVIEW}{WEBSETTINGS}{OBJECT})V", access=ACC_PUBLIC, locals_=2)
    m.const4(0, 1)
    m.invoke_virtual(WEBSETTINGS, "setJavaScriptEnabled", f"({BOOL})V", [m.param_reg(1), 0])
    m.const_string(1, "sdk")
    m.invoke_virtual(WEBVIEW, "addJavascriptInterface", f"({OBJECT}{STRING})V",
                     [m.param_reg(0), m.param_reg(2), 1])
    m.return_void()


def pattern_dex() -> bytes:
    dex = DexBuilder()
    _vulnerable_webview(dex)
    _safe_webview(dex)
    _insecure_ssl_client(dex)
    _safe_ssl_client(dex)
    _world_readable_prefs(dex)
    _runtime_exec(dex)
    _sdk_webview(dex)
    return dex.build()
