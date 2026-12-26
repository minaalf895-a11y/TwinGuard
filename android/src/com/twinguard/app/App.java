package com.twinguard.app;

import android.app.Application;

/** Owns the engine so monitoring survives the activity being closed. */
public class App extends Application {
    private Core core;

    /** Main thread only. */
    Core core() {
        if (core == null) core = new Core(this);
        return core;
    }
}
