package com.twinguard.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.AlertDialog;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.ContentValues;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.MutableContextWrapper;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.provider.Settings;
import android.util.AtomicFile;
import android.util.Log;
import android.view.ViewGroup;
import android.webkit.JavascriptInterface;
import android.webkit.JsResult;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLPeerUnverifiedException;

/** Everything the shared interface needs from Android. */
@SuppressWarnings("deprecation")
final class Core {
    static final String CH_WATCH = "watch", CH_ALERT = "alerts";
    private static final String TAG = "TwinGuard";

    private final Context app;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService work = Executors.newFixedThreadPool(3);
    private final Object scanLock = new Object();
    private MutableContextWrapper wrap;
    private WebView web;
    private MainActivity activity;
    private boolean visible, monitor;
    private int interval = 30, noteId = 100;

    private final Runnable tick = new Runnable() {
        @Override public void run() {
            if (monitor && (visible || WatchService.running)) js("window.__tgTick&&__tgTick()");
            schedule();
        }
    };

    Core(Context app) {
        this.app = app;
        NotificationManager nm = app.getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CH_WATCH, "Monitoring", NotificationManager.IMPORTANCE_LOW));
        NotificationChannel c = new NotificationChannel(CH_ALERT, "Fake network alerts", NotificationManager.IMPORTANCE_HIGH);
        c.enableVibration(true);
        nm.createNotificationChannel(c);
        build();
    }

    /* ---------- page ---------- */
    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    private void build() {
        wrap = new MutableContextWrapper(app);
        web = new WebView(wrap);
        web.setBackgroundColor(app.getColor(R.color.bg));
        web.setOverScrollMode(android.view.View.OVER_SCROLL_NEVER);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setAllowFileAccess(false); // the bundled page still loads; nothing else on disk does
        s.setAllowContentAccess(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setTextZoom(100);
        web.addJavascriptInterface(new Bridge(), "TGNative");
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) { return true; } // one page only

            @Override public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail d) {
                ViewGroup p = (ViewGroup) v.getParent();
                if (p != null) p.removeView(v);
                v.destroy();
                build();
                if (activity != null) activity.attach();
                return true;
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onJsConfirm(WebView v, String url, String text, final JsResult r) {
                if (activity == null || activity.isFinishing()) { r.cancel(); return true; }
                new AlertDialog.Builder(activity).setMessage(text)
                        .setPositiveButton("Continue", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { r.confirm(); } })
                        .setNegativeButton("Cancel", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { r.cancel(); } })
                        .setOnCancelListener(new DialogInterface.OnCancelListener() { @Override public void onCancel(DialogInterface d) { r.cancel(); } }).show();
                return true;
            }
        });
        web.loadUrl("file:///android_asset/index.html");
    }

    WebView web() { return web; }
    void attach(MainActivity a) { activity = a; wrap.setBaseContext(a); }
    void detach(MainActivity a) { if (activity == a) { activity = null; wrap.setBaseContext(app); } }
    void setVisible(boolean v) { visible = v; }

    void js(final String code) {
        main.post(new Runnable() { @Override public void run() { web.evaluateJavascript(code, null); } });
    }

    void open(Intent i) {
        try {
            if (activity != null) activity.startActivity(i);
            else app.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (ActivityNotFoundException e) {
            Log.w(TAG, "no settings screen", e);
        }
    }

    /* ---------- monitoring ---------- */
    private boolean granted() { return app.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED; }

    void schedule() { main.removeCallbacks(tick); main.postDelayed(tick, interval * 1000L); }

    /** Main thread. Android only lets the service start while the app is on screen. */
    void applyMonitor() {
        Intent i = new Intent(app, WatchService.class);
        if (monitor && granted()) {
            if (visible && !WatchService.running) {
                try { app.startForegroundService(i); } catch (RuntimeException e) { Log.w(TAG, "service not started", e); }
            }
        } else if (WatchService.running) app.stopService(i);
        schedule();
    }

    /* ---------- bridge ---------- */
    private final class Bridge {
        @JavascriptInterface public void call(final int id, final String method, final String arg) {
            work.execute(new Runnable() {
                @Override public void run() {
                    String out;
                    try { out = handle(method, arg); }
                    catch (Exception e) { Log.w(TAG, method, e); out = "{\"ok\":false,\"error\":\"failed\"}"; }
                    js("__tgReply(" + id + "," + JSONObject.quote(out) + ")");
                }
            });
        }
    }

    private String handle(String m, String arg) throws Exception {
        final String ok = "{\"ok\":true}";
        switch (m) {
            case "scan": synchronized (scanLock) { return scan().toString(); }
            case "check": return new JSONObject().put("items", check()).toString();
            case "load": synchronized (this) {
                AtomicFile f = state();
                try { return new JSONObject(new String(f.readFully(), StandardCharsets.UTF_8)).toString(); }
                catch (IOException e) { return "null"; }
                catch (JSONException e) { return "null"; }
            }
            case "save": synchronized (this) {
                AtomicFile f = state();
                FileOutputStream o = f.startWrite();
                try { o.write(arg.getBytes(StandardCharsets.UTF_8)); f.finishWrite(o); }
                catch (IOException e) { f.failWrite(o); throw e; }
                return ok;
            }
            case "config": {
                final JSONObject c = new JSONObject(arg);
                main.post(new Runnable() { @Override public void run() {
                    interval = Math.max(15, Math.min(3600, c.optInt("interval", 30)));
                    monitor = c.optBoolean("monitor", true);
                    applyMonitor();
                } });
                return ok;
            }
            case "notify": {
                JSONObject n = new JSONObject(arg);
                PendingIntent open = PendingIntent.getActivity(app, 0, new Intent(app, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
                app.getSystemService(NotificationManager.class).notify(noteId = 100 + (noteId - 99) % 20,
                        new Notification.Builder(app, CH_ALERT).setSmallIcon(R.drawable.ic_stat).setContentTitle(n.getString("title"))
                                .setContentText(n.getString("body")).setContentIntent(open).setAutoCancel(true).setColor(0xffb3261a).build());
                return ok;
            }
            case "fix": {
                final String k = String.valueOf(new JSONTokener(arg).nextValue());
                main.post(new Runnable() { @Override public void run() { fix(k); } });
                return ok;
            }
            case "export": return export(new JSONObject(arg)).toString();
            default: return "{\"ok\":false}";
        }
    }

    private AtomicFile state() { return new AtomicFile(new File(app.getFilesDir(), "state.json")); }

    private void fix(String k) {
        if (k.equals("permission")) { if (activity != null) activity.askPermission(); }
        else if (k.equals("location_off")) open(new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS));
        else if (k.equals("wifi_off")) open(new Intent(Build.VERSION.SDK_INT >= 29 ? Settings.Panel.ACTION_WIFI : Settings.ACTION_WIFI_SETTINGS));
    }

    private JSONObject export(JSONObject f) throws Exception {
        String name = f.getString("name").replaceAll("[^A-Za-z0-9._ -]", "_");
        byte[] data = f.getString("text").getBytes(StandardCharsets.UTF_8);
        JSONObject r = new JSONObject().put("ok", true);
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues v = new ContentValues();
            v.put(MediaStore.Downloads.DISPLAY_NAME, name);
            v.put(MediaStore.Downloads.MIME_TYPE, "text/html");
            Uri u = app.getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
            if (u == null) return r.put("ok", false);
            OutputStream o = app.getContentResolver().openOutputStream(u);
            if (o == null) return r.put("ok", false);
            try { o.write(data); } finally { o.close(); }
            return r.put("where", "Downloads");
        }
        File dir = app.getExternalFilesDir(null);
        if (dir == null) return r.put("ok", false);
        FileOutputStream o = new FileOutputStream(new File(dir, name));
        try { o.write(data); } finally { o.close(); }
        return r.put("where", "Android/data/" + app.getPackageName() + "/files");
    }

    /* ---------- scanning ---------- */
    private static JSONObject error(String e) throws JSONException { return new JSONObject().put("ok", false).put("error", e); }

    private JSONObject scan() throws Exception {
        WifiManager wm = app.getSystemService(WifiManager.class);
        if (wm == null) return error("no_adapter");
        if (!granted()) return error("permission");
        LocationManager lm = app.getSystemService(LocationManager.class);
        boolean loc = Build.VERSION.SDK_INT >= 28 ? lm != null && lm.isLocationEnabled()
                : Settings.Secure.getInt(app.getContentResolver(), Settings.Secure.LOCATION_MODE, 0) != 0;
        if (!loc) return error("location_off");
        if (!wm.isWifiEnabled() && !wm.isScanAlwaysAvailable()) return error("wifi_off");

        final CountDownLatch done = new CountDownLatch(1);
        final boolean[] updated = {false};
        BroadcastReceiver rx = new BroadcastReceiver() {
            @Override public void onReceive(Context c, Intent i) {
                updated[0] = i.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, true);
                done.countDown();
            }
        };
        app.registerReceiver(rx, new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION));
        boolean fresh;
        try { fresh = wm.startScan() && done.await(10, TimeUnit.SECONDS) && updated[0]; }
        finally { app.unregisterReceiver(rx); }

        List<ScanResult> list = wm.getScanResults();
        long newest = 0;
        for (ScanResult r : list) newest = Math.max(newest, r.timestamp);
        JSONArray aps = new JSONArray();
        for (ScanResult r : list) {
            if (r.BSSID == null || newest - r.timestamp > 25000000L) continue; // vanished but still cached
            JSONObject a = new JSONObject().put("ssid", r.SSID == null ? "" : r.SSID).put("bssid", r.BSSID).put("freq", r.frequency)
                    .put("rssi", r.level).put("caps", r.capabilities == null || r.capabilities.isEmpty() ? "[ESS]" : r.capabilities).put("width", width(r.channelWidth));
            if (Build.VERSION.SDK_INT >= 30) a.put("ies", elements(r));
            aps.put(a);
        }
        JSONObject out = new JSONObject().put("ok", true).put("fresh", fresh).put("aps", aps);
        JSONObject link = link(wm);
        if (link != null) out.put("link", link);
        return out;
    }

    private static int width(int w) { return w == 1 ? 40 : w == 2 ? 80 : w == 3 || w == 4 ? 160 : w == 5 ? 320 : 20; }

    @android.annotation.TargetApi(30)
    private static String elements(ScanResult r) {
        StringBuilder sb = new StringBuilder();
        List<ScanResult.InformationElement> ies = r.getInformationElements();
        if (ies == null) return "";
        for (ScanResult.InformationElement e : ies) {
            ByteBuffer b = e.getBytes();
            boolean ext = e.getId() == 255;
            int n = b.remaining() + (ext ? 1 : 0);
            if (n > 255 || sb.length() > 8000) continue;
            hex(sb, e.getId()); hex(sb, n);
            if (ext) hex(sb, e.getIdExt());
            while (b.hasRemaining()) hex(sb, b.get());
        }
        return sb.toString();
    }

    private static void hex(StringBuilder sb, int v) { sb.append(Character.forDigit(v >> 4 & 15, 16)).append(Character.forDigit(v & 15, 16)); }

    private JSONObject link(WifiManager wm) throws JSONException {
        WifiInfo w = wm.getConnectionInfo();
        if (w == null || w.getBSSID() == null || w.getSSID() == null || w.getSSID().equals("<unknown ssid>") || w.getBSSID().equals("02:00:00:00:00:00")) return null;
        String s = w.getSSID();
        if (s.length() > 1 && s.startsWith("\"") && s.endsWith("\"")) s = s.substring(1, s.length() - 1);
        JSONObject l = new JSONObject().put("ssid", s).put("bssid", w.getBSSID().toLowerCase(java.util.Locale.ROOT));
        DhcpInfo d = wm.getDhcpInfo();
        if (d != null && d.ipAddress != 0) l.put("ip", ip(d.ipAddress));
        if (d != null && d.gateway != 0) l.put("gw", ip(d.gateway));
        return l;
    }

    private static String ip(int v) { return (v & 255) + "." + (v >> 8 & 255) + "." + (v >> 16 & 255) + "." + (v >> 24 & 255); }

    /* ---------- connection check ---------- */
    private static JSONObject item(String state, String title, String detail) throws JSONException {
        return new JSONObject().put("state", state).put("title", title).put("detail", detail);
    }

    private JSONArray check() throws JSONException {
        JSONArray out = new JSONArray();
        ConnectivityManager cm = app.getSystemService(ConnectivityManager.class);
        Network wifi = null; // bind to Wi-Fi: Android may be sending normal traffic over mobile data
        for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities c = cm.getNetworkCapabilities(n);
            if (c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) wifi = n;
        }
        if (wifi == null) return out;
        out.put(portal(wifi)).put(tls(wifi, "www.google.com")).put(tls(wifi, "one.one.one.one")).put(dns(wifi));
        return out;
    }

    private static JSONObject portal(Network n) throws JSONException {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) n.openConnection(new URL("http://connectivitycheck.gstatic.com/generate_204"));
            c.setInstanceFollowRedirects(false); c.setConnectTimeout(8000); c.setReadTimeout(8000); c.setUseCaches(false);
            if (c.getResponseCode() == 204) return item("ok", "Web pages arrive unmodified", "No sign-in page is standing between you and the internet.");
            return item("warn", "A sign-in page is intercepting web traffic", "Normal in hotels, airports and cafes. Fake access points use the same trick, so never enter an email, bank or Wi-Fi password there.");
        } catch (IOException e) {
            return item("na", "Sign-in page test did not finish", "The test page could not be reached.");
        } finally { if (c != null) c.disconnect(); }
    }

    private static JSONObject tls(Network n, String host) throws JSONException {
        HttpsURLConnection c = null;
        try {
            c = (HttpsURLConnection) n.openConnection(new URL("https://" + host + "/"));
            c.setInstanceFollowRedirects(false); c.setConnectTimeout(8000); c.setReadTimeout(8000); c.setRequestMethod("HEAD");
            c.connect();
            String dn = ((X509Certificate) c.getServerCertificates()[0]).getIssuerX500Principal().getName(), org = dn;
            for (String p : dn.split("(?<!\\\\),")) if (p.startsWith("O=")) org = p.substring(2).replace("\\", "");
            if (host.equals("www.google.com") && !org.contains("Google Trust Services"))
                return item("warn", "Secure traffic is being inspected", "Google's certificate was issued by “" + org + "” instead of Google. Security apps or company settings can do this. If you use neither, do not trust this connection.");
            return item("ok", "Genuine certificate for " + host, "Issued by " + org + ".");
        } catch (SSLPeerUnverifiedException e) {
            return fake(host);
        } catch (IOException e) {
            for (Throwable t = e; t != null; t = t.getCause()) {
                if (t instanceof CertificateExpiredException || t instanceof CertificateNotYetValidException)
                    return item("warn", "Certificate dates do not match", "The certificate for " + host + " looks expired. Check that your phone's date and time are correct, then run this again.");
            }
            for (Throwable t = e; t != null; t = t.getCause()) if (t instanceof CertificateException) return fake(host);
            return item("na", "Could not reach " + host, "The secure connection did not complete, so nothing can be said about it.");
        } finally { if (c != null) c.disconnect(); }
    }

    private static JSONObject fake(String host) throws JSONException {
        return item("bad", "Fake certificate for " + host, "The network answered with a certificate that is not genuine. Someone may be reading your secure traffic.");
    }

    private static JSONObject dns(Network n) throws JSONException {
        try {
            StringBuilder got = new StringBuilder();
            for (InetAddress a : n.getAllByName("one.one.one.one")) {
                String s = a.getHostAddress();
                if (s.equals("1.1.1.1") || s.equals("1.0.0.1") || s.startsWith("2606:4700:4700:")) return item("ok", "Website names are answered truthfully", "A name with a known address came back correct.");
                got.append(got.length() > 0 ? ", " : "").append(s);
            }
            return item("bad", "Website names are being redirected", "“one.one.one.one” should lead to 1.1.1.1 but this network answered " + got + ".");
        } catch (IOException e) {
            return item("na", "DNS test did not finish", "The name server did not answer.");
        }
    }
}
