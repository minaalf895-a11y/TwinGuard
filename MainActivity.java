package com.twinguard.app;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.ViewGroup;
import android.webkit.ValueCallback;
import android.widget.FrameLayout;

public class MainActivity extends Activity {
    private static final int REQ = 7;
    private Core core;
    private FrameLayout root;
    private long asked;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        core = ((App) getApplication()).core();
        root = new FrameLayout(this);
        setContentView(root);
        attach();
    }

    void attach() {
        core.attach(this);
        ViewGroup old = (ViewGroup) core.web().getParent();
        if (old != null) old.removeView(core.web());
        root.removeAllViews();
        root.addView(core.web(), new FrameLayout.LayoutParams(-1, -1));
    }

    @Override protected void onStart() { super.onStart(); core.setVisible(true); }

    @Override protected void onResume() {
        super.onResume();
        core.applyMonitor();
        core.js("window.__tgScan&&__tgScan()");
    }

    @Override protected void onStop() { core.setVisible(false); super.onStop(); }

    @Override protected void onDestroy() {
        root.removeAllViews();
        core.detach(this);
        super.onDestroy();
    }

    void askPermission() {
        asked = System.currentTimeMillis();
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.POST_NOTIFICATIONS}, REQ);
        } else {
            requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION}, REQ);
        }
    }

    @Override public void onRequestPermissionsResult(int code, String[] names, int[] results) {
        super.onRequestPermissionsResult(code, names, results);
        if (code != REQ) return;
        if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED) {
            core.applyMonitor();
            core.js("window.__tgScan&&__tgScan()");
        } else if (names.length > 0 && !shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_FINE_LOCATION)
                && System.currentTimeMillis() - asked < 600) {
            // Android answered without showing a dialog: the choice can only be changed in system settings.
            core.open(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", getPackageName(), null)));
        }
    }

    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() {
        core.web().evaluateJavascript("window.__tgBack?__tgBack():false", new ValueCallback<String>() {
            @Override public void onReceiveValue(String handled) {
                if (!"true".equals(handled)) moveTaskToBack(true);
            }
        });
    }
}
