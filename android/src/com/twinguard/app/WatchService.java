package com.twinguard.app;

import android.app.Notification;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

/** Keeps the process eligible to scan while another app is in front. */
public class WatchService extends Service {
    static final String STOP = "stop";
    static volatile boolean running;

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            stopSelf();
            return START_NOT_STICKY;
        }
        Core core = ((App) getApplication()).core();
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, WatchService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, Core.CH_WATCH).setSmallIcon(R.drawable.ic_stat)
                .setContentTitle("Watching for fake Wi-Fi").setContentText("You will be alerted if an evil twin appears.")
                .setContentIntent(open).setOngoing(true).setColor(getColor(R.color.accent))
                .addAction(new Notification.Action.Builder(null, "Stop", stop).build()).build();
        try {
            if (Build.VERSION.SDK_INT >= 29) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION);
            else startForeground(1, n);
            running = true;
            core.schedule();
        } catch (RuntimeException e) { // permission withdrawn, or started too late
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    @Override public void onDestroy() { running = false; super.onDestroy(); }
}
