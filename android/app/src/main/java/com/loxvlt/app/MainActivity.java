package com.loxvlt.app;

import android.os.Bundle;
import android.view.WindowManager;
import com.getcapacitor.BridgeActivity;
import com.loxvlt.app.security.LoxvltSecurityPlugin;

public class MainActivity extends BridgeActivity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        // Enforce FLAG_SECURE early to prevent vault content from appearing in Android recent-app previews
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        registerPlugin(LoxvltSecurityPlugin.class);
        super.onCreate(savedInstanceState);
    }
}
