package com.edikiuspy.ps5blu;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.widget.ArrayAdapter;
import android.widget.ListPopupWindow;
import java.util.ArrayList;
import java.util.List;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.text.InputType;
import android.text.method.LinkMovementMethod;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final String DEFAULT_FIRMWARE = "13.60";

    private RuntimeAssets ra;
    private SharedPreferences prefs;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private EditText ifaceEdit;
    private EditText ipEdit;
    private TextView fwValueView;
    private ListPopupWindow fwPopup;
    private final List<String> firmwareOptions = new ArrayList<>();
    private String fwSelected = DEFAULT_FIRMWARE;
    private boolean loadingOptions = true;
    private EditText repoEdit;
    private EditText refEdit;
    private CheckBox loopCheck;
    private CheckBox verboseCheck;
    private Button runBtn;
    private Button stopBtn;
    private Button updateBtn;
    private Button restoreBtn;
    private TextView statusText;
    private TextView rootText;
    private TextView sourceText;
    private TextView logText;
    private ScrollView logScroll;

    private final StringBuilder logBuf = new StringBuilder();
    private volatile Process proc;
    private volatile Thread readerThread;
    private volatile boolean running;
    private volatile boolean stopRequested;
    private volatile boolean successSeen;
    private volatile boolean stopScheduled;
    private PowerManager.WakeLock wakeLock;
    private boolean prepared;
    private boolean preparing;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ra = RuntimeAssets.get(this);
        prefs = getSharedPreferences("config", MODE_PRIVATE);
        loadFirmwareOptions();
        setupUi();
        loadPrefs();
        attachAutoSave();
        loadingOptions = false;
        appendLog(getString(R.string.app_name) + " " + versionName() + " ready.");

        io.execute(() -> {
            boolean first = !ra.runtimeReady() || !ra.appReady();
            if (first) {
                runOnUiThread(() -> {
                    preparing = true;
                    statusText.setText("Preparing Python runtime (first launch, ~50 MB)...");
                    runBtn.setEnabled(false);
                    updateBtn.setEnabled(false);
                    restoreBtn.setEnabled(false);
                });
                appendLog("[*] Extracting bundled Python runtime and exploit...");
            }
            try {
                ra.ensureRuntime(MainActivity.this);
                ra.ensureBundledApp(MainActivity.this);
                runOnUiThread(() -> {
                    preparing = false;
                    prepared = true;
                    statusText.setText("Ready");
                    refreshSourceLine();
                    if (!running) {
                        runBtn.setEnabled(true);
                        updateBtn.setEnabled(true);
                        restoreBtn.setEnabled(true);
                    }
                    appendLog("[*] Runtime and exploit files ready.");
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    preparing = false;
                    prepared = false;
                    statusText.setText("Setup failed");
                    appendLog("[!] Setup failed: " + e.getMessage());
                });
            }
        });
    }

    private String versionName() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception e) {
            return "?";
        }
    }

    private int dp(float v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    private GradientDrawable rounded(int fill, float radiusDp, int strokeColor, float strokeDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        if (strokeDp > 0) d.setStroke(dp(strokeDp), strokeColor);
        return d;
    }

    private TextView label(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(getColor(R.color.ui_muted));
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        tv.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        tv.setLetterSpacing(0.02f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(6);
        tv.setLayoutParams(lp);
        return tv;
    }

    private EditText edit(String text, String hint) {
        EditText e = new EditText(this);
        e.setText(text);
        e.setHint(hint);
        e.setSingleLine(true);
        e.setTextColor(getColor(R.color.ui_foreground));
        e.setHintTextColor(getColor(R.color.ui_hint));
        e.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        e.setInputType(InputType.TYPE_CLASS_TEXT);
        e.setBackground(rounded(getColor(R.color.ui_field), 7, getColor(R.color.ui_outline), 1));
        e.setPadding(dp(12), 0, dp(12), 0);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(44));
        lp.bottomMargin = dp(8);
        e.setLayoutParams(lp);
        return e;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(14), dp(16), dp(12));
        c.setBackground(rounded(getColor(R.color.ui_surface), 12, getColor(R.color.ui_outline), 0));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        c.setLayoutParams(lp);
        return c;
    }

    private Button button(String text, int bgColor, int fgColor) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(fgColor);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(rounded(bgColor, 7, bgColor, 0));
        b.setBackgroundTintList(ColorStateList.valueOf(bgColor));
        b.setStateListAnimator(null);
        b.setPadding(dp(10), 0, dp(10), 0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(46), 1f);
        lp.setMargins(dp(4), dp(4), dp(4), dp(4));
        b.setLayoutParams(lp);
        return b;
    }

    private void setupUi() {
        Window w = getWindow();
        int background = getColor(R.color.ui_background);
        w.setStatusBarColor(background);
        w.setNavigationBarColor(background);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(background);
        root.setPadding(dp(16), dp(12), dp(16), dp(24));
        root.setFitsSystemWindows(true);

        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);
        ImageView mark = new ImageView(this);
        mark.setImageResource(R.drawable.ic_launcher_foreground);
        if (android.os.Build.VERSION.SDK_INT >= 31) {
            mark.setImageTintList(ColorStateList.valueOf(getColor(R.color.ui_accent)));
        }
        mark.setScaleType(ImageView.ScaleType.CENTER_CROP);
        header.addView(mark, new LinearLayout.LayoutParams(dp(42), dp(68)));

        TextView title = new TextView(this);
        title.setText(R.string.app_name);
        title.setTextColor(getColor(R.color.ui_foreground));
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setLetterSpacing(-0.04f);
        title.setPaddingRelative(dp(10), 0, 0, 0);
        header.addView(title);
        root.addView(header);

        TextView subtitle = new TextView(this);
        subtitle.setText("DHCPv6 RCE  ›  Relapse  ›  elfldr  ›  pldmgr   ·   rooted Android");
        subtitle.setTextColor(getColor(R.color.ui_muted));
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        subtitle.setPadding(0, 0, 0, dp(16));
        root.addView(subtitle);

        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setPadding(0, 0, 0, dp(16));
        statusText = new TextView(this);
        statusText.setText("Preparing...");
        statusText.setTextColor(getColor(R.color.ui_accent));
        statusText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        statusText.setPadding(0, 0, 0, dp(4));
        statusText.setTypeface(Typeface.DEFAULT_BOLD);
        statusCard.addView(statusText);

        rootText = new TextView(this);
        rootText.setText("Root: requested on Run (grant su access)");
        rootText.setTextColor(getColor(R.color.ui_muted));
        rootText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusCard.addView(rootText);

        sourceText = new TextView(this);
        sourceText.setText("Exploit source: loading...");
        sourceText.setTextColor(getColor(R.color.ui_muted));
        sourceText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusCard.addView(sourceText);
        root.addView(statusCard);

        LinearLayout configCard = card();
        configCard.addView(label("Interface (facing the PS5)"));
        ifaceEdit = edit(prefs.getString("iface", ""), "wlan0");
        configCard.addView(ifaceEdit);
        configCard.addView(label("PS5 IPv4 address"));
        ipEdit = edit(prefs.getString("target_ip", ""), "192.168.0.175");
        configCard.addView(ipEdit);
        configCard.addView(label("Firmware"));
        fwValueView = new TextView(this);
        fwValueView.setTextColor(getColor(R.color.ui_foreground));
        fwValueView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        fwValueView.setSingleLine(true);
        fwValueView.setGravity(Gravity.CENTER_VERTICAL);
        fwValueView.setPadding(dp(12), 0, dp(12), 0);
        fwValueView.setBackground(rounded(getColor(R.color.ui_field), 7, getColor(R.color.ui_outline), 1));
        LinearLayout.LayoutParams fwLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(44));
        fwLp.bottomMargin = dp(8);
        fwValueView.setLayoutParams(fwLp);
        fwValueView.setOnClickListener(v -> showFirmwarePopup());
        configCard.addView(fwValueView);

        LinearLayout checks = new LinearLayout(this);
        checks.setOrientation(LinearLayout.HORIZONTAL);
        loopCheck = new CheckBox(this);
        loopCheck.setText("Loop until success (--loop)");
        loopCheck.setTextColor(getColor(R.color.ui_foreground));
        loopCheck.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        loopCheck.setChecked(prefs.getBoolean("loop", true));
        loopCheck.setButtonTintList(ColorStateList.valueOf(getColor(R.color.ui_accent)));
        checks.addView(loopCheck);
        verboseCheck = new CheckBox(this);
        verboseCheck.setText("Verbose");
        verboseCheck.setTextColor(getColor(R.color.ui_foreground));
        verboseCheck.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        verboseCheck.setChecked(prefs.getBoolean("verbose", false));
        verboseCheck.setButtonTintList(ColorStateList.valueOf(getColor(R.color.ui_accent)));
        checks.addView(verboseCheck);
        configCard.addView(checks);

        LinearLayout runRow = new LinearLayout(this);
        runRow.setOrientation(LinearLayout.HORIZONTAL);
        runBtn = button("Run exploit", getColor(R.color.ui_accent), getColor(R.color.ui_on_accent));
        stopBtn = button("Stop", getColor(R.color.ui_secondary), getColor(R.color.ui_foreground));
        stopBtn.setEnabled(false);
        runRow.addView(runBtn);
        runRow.addView(stopBtn);
        configCard.addView(runRow);
        root.addView(configCard);

        logScroll = new ScrollView(this);
        logScroll.setBackground(rounded(getColor(R.color.ui_log_surface), 10, getColor(R.color.ui_log_outline), 1));
        logScroll.setPadding(dp(14), dp(12), dp(14), dp(12));
        logScroll.setFillViewport(true);
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(240));
        logLp.bottomMargin = dp(12);
        logScroll.setLayoutParams(logLp);

        logText = new TextView(this);
        logText.setTypeface(Typeface.MONOSPACE);
        logText.setTextColor(getColor(R.color.ui_log_text));
        logText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        logText.setLineSpacing(dp(2), 1f);
        logText.setTextIsSelectable(true);
        logText.setMovementMethod(LinkMovementMethod.getInstance());
        logScroll.addView(logText, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(logScroll);

        LinearLayout updateCard = card();
        updateCard.addView(label("Update source (GitHub owner/repo)"));
        repoEdit = edit(prefs.getString("repo", "Darkatek7/ps5-blu-point-autoloader"), "Darkatek7/ps5-blu-point-autoloader");
        updateCard.addView(repoEdit);
        updateCard.addView(label("Branch / tag / commit"));
        refEdit = edit(prefs.getString("ref", "main"), "main");
        updateCard.addView(refEdit);

        LinearLayout updateRow = new LinearLayout(this);
        updateRow.setOrientation(LinearLayout.HORIZONTAL);
        updateBtn = button("Update exploit", getColor(R.color.ui_secondary), getColor(R.color.ui_foreground));
        restoreBtn = button("Restore bundled", getColor(R.color.ui_secondary), getColor(R.color.ui_foreground));
        updateRow.addView(updateBtn);
        updateRow.addView(restoreBtn);
        updateCard.addView(updateRow);

        TextView updateNote = new TextView(this);
        updateNote.setText("Downloads the repo tarball from GitHub into app storage. 6.50 compatibility fixes are applied automatically only for older/custom forks that lack them.");
        updateNote.setTextColor(getColor(R.color.ui_muted));
        updateNote.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        updateCard.addView(updateNote);
        root.addView(updateCard);

        ScrollView outer = new ScrollView(this);
        outer.setBackgroundColor(background);
        outer.setFitsSystemWindows(true);
        outer.setFillViewport(true);
        outer.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(outer);

        runBtn.setOnClickListener(v -> onRunClicked());
        stopBtn.setOnClickListener(v -> onStopClicked());
        updateBtn.setOnClickListener(v -> onUpdateClicked());
        restoreBtn.setOnClickListener(v -> onRestoreClicked());

        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        if (pm != null) wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ps5blu:exploit");
    }

    private void loadFirmwareOptions() {
        firmwareOptions.clear();
        try (InputStream in = getAssets().open("firmwares.txt");
             BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty() && !firmwareOptions.contains(line)) firmwareOptions.add(line);
            }
        } catch (IOException ignored) {}
        if (!firmwareOptions.contains(DEFAULT_FIRMWARE)) firmwareOptions.add(DEFAULT_FIRMWARE);
    }

    private void showFirmwarePopup() {
        if (fwPopup == null) {
            fwPopup = new ListPopupWindow(this);
            fwPopup.setAnchorView(fwValueView);
            fwPopup.setModal(true);
            fwPopup.setBackgroundDrawable(rounded(getColor(R.color.ui_surface), 12, getColor(R.color.ui_outline), 1));
            ArrayAdapter<String> adapter = new ArrayAdapter<String>(
                    this, android.R.layout.simple_list_item_1, firmwareOptions) {
                @Override
                public View getView(int position, View convertView, ViewGroup parent) {
                    TextView tv = (TextView) super.getView(position, convertView, parent);
                    tv.setTextColor(getColor(R.color.ui_foreground));
                    tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
                    tv.setPadding(dp(14), dp(11), dp(14), dp(11));
                    tv.setBackgroundColor(getColor(R.color.ui_surface));
                    return tv;
                }
            };
            fwPopup.setAdapter(adapter);
            fwPopup.setOnItemClickListener((parent, view, position, id) -> {
                if (position >= 0 && position < firmwareOptions.size()) {
                    fwSelected = firmwareOptions.get(position);
                    updateFirmwareLabel();
                    persistOptions();
                }
                if (fwPopup != null) fwPopup.dismiss();
            });
        }
        fwPopup.setWidth(Math.max(fwValueView.getWidth(), dp(180)));
        fwPopup.show();
    }

    private void updateFirmwareLabel() {
        fwValueView.setText(fwSelected + "    ▾");
    }

    private void attachAutoSave() {
        TextWatcher watcher = new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                if (!loadingOptions) persistOptions();
            }
        };
        ifaceEdit.addTextChangedListener(watcher);
        ipEdit.addTextChangedListener(watcher);
        repoEdit.addTextChangedListener(watcher);
        refEdit.addTextChangedListener(watcher);
        loopCheck.setOnCheckedChangeListener((b, checked) -> { if (!loadingOptions) persistOptions(); });
        verboseCheck.setOnCheckedChangeListener((b, checked) -> { if (!loadingOptions) persistOptions(); });
    }

    private void persistOptions() {
        if (loadingOptions || prefs == null || ifaceEdit == null) return;
        prefs.edit()
                .putString("iface", ifaceEdit.getText().toString())
                .putString("target_ip", ipEdit.getText().toString())
                .putString("firmware", fwSelected)
                .putString("repo", repoEdit.getText().toString())
                .putString("ref", refEdit.getText().toString())
                .putBoolean("loop", loopCheck.isChecked())
                .putBoolean("verbose", verboseCheck.isChecked())
                .apply();
    }

    @Override
    protected void onPause() {
        persistOptions();
        super.onPause();
    }

    private void loadPrefs() {
        String iface = prefs.getString("iface", "");
        if (iface == null || iface.trim().isEmpty()) iface = detectInterface();
        ifaceEdit.setText(iface);
        String ip = prefs.getString("target_ip", "");
        if (ip.trim().isEmpty()) ip = "192.168.0.175";
        ipEdit.setText(ip);
        String fw = prefs.getString("firmware", "");
        if (fw.trim().isEmpty()) fw = DEFAULT_FIRMWARE;
        if (!firmwareOptions.contains(fw)) firmwareOptions.add(fw);
        fwSelected = fw;
        updateFirmwareLabel();
    }

    private boolean savePrefs() {
        String iface = ifaceEdit.getText().toString().trim();
        String ip = ipEdit.getText().toString().trim();
        String fw = fwSelected;
        if (!iface.matches("[A-Za-z0-9_.:@-]+")) {
            toast("Invalid interface name");
            return false;
        }
        if (!isValidIpv4(ip)) {
            toast("Invalid PS5 IPv4 address");
            return false;
        }
        if (!fw.matches("\\d+\\.\\d{2}")) {
            toast("Firmware must look like 6.50 or 13.00");
            return false;
        }
        persistOptions();
        return true;
    }

    private void saveUpdatePrefs() {
        prefs.edit()
                .putString("repo", repoEdit.getText().toString().trim())
                .putString("ref", refEdit.getText().toString().trim())
                .apply();
    }

    private static boolean isValidIpv4(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) return false;
            try {
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) return false;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    private String detectInterface() {
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            String fallback = null;
            while (ifs != null && ifs.hasMoreElements()) {
                NetworkInterface ni = ifs.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                String name = ni.getName();
                if (name.startsWith("rmnet") || name.startsWith("dummy") || name.startsWith("tun")
                        || name.startsWith("ip6") || name.startsWith("sit") || name.startsWith("ifb")
                        || name.startsWith("gre")) continue;
                for (InterfaceAddress ia : ni.getInterfaceAddresses()) {
                    if (ia.getAddress() instanceof Inet4Address) {
                        InetAddress a = ia.getAddress();
                        if (a.isSiteLocalAddress()) return name;
                        if (fallback == null) fallback = name;
                    }
                }
            }
            return fallback != null ? fallback : "wlan0";
        } catch (Exception e) {
            return "wlan0";
        }
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }

    private void appendLog(String line) {
        try { Log.d("PS5BLU", line); } catch (Exception ignored) {}
        ui.post(() -> {
            if (logBuf.length() > 300000) logBuf.delete(0, logBuf.length() - 200000);
            logBuf.append(line).append('\n');
            logText.setText(logBuf.toString());
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    private void refreshSourceLine() {
        Properties p = ra.loadMeta();
        String source = p.getProperty("source", "Unknown");
        String repo = p.getProperty("repo", "");
        String ref = p.getProperty("ref", "");
        String updated = p.getProperty("updated", "");
        String compat = p.getProperty("compat", "");
        StringBuilder sb = new StringBuilder("Exploit source: ").append(source);
        if (!repo.isEmpty() && !"bundled".equals(repo)) sb.append(" · ").append(repo).append("@").append(ref);
        if (!updated.isEmpty()) sb.append(" · ").append(updated);
        if ("yes".equals(compat)) sb.append(" · 6.50 fixes");
        sourceText.setText(sb.toString());
    }

    private void onRunClicked() {
        if (running) return;
        if (!prepared || preparing) {
            appendLog("[!] Still preparing runtime/files, wait a moment...");
            return;
        }
        if (!savePrefs()) return;
        runBtn.setEnabled(false);
        updateBtn.setEnabled(false);
        restoreBtn.setEnabled(false);
        rootText.setText("Root: requesting su access...");
        appendLog("[*] Checking root...");
        io.execute(() -> {
            RootShell.Result r = RootShell.run("id", 30000);
            boolean ok = !r.timedOut && r.output.contains("uid=0");
            ui.post(() -> {
                if (ok) {
                    rootText.setText("Root: OK (uid=0)");
                    startRootProcess();
                } else {
                    rootText.setText(r.timedOut ? "Root: timeout (grant su prompt)" : "Root: not granted");
                    appendLog("[!] Root check failed: " + (r.timedOut ? "su timed out" : r.output.trim()));
                    appendLog("    Grant root to " + getString(R.string.app_name) + " (Magisk/KernelSU).");
                    appendLog("    KernelSU: if no prompt appears, open the app profile and enable Superuser.");
                    statusText.setText("Root denied");
                    runBtn.setEnabled(true);
                    updateBtn.setEnabled(true);
                    restoreBtn.setEnabled(true);
                }
            });
        });
    }

    private void startRootProcess() {
        try {
            ra.prepareBase();
            ra.tmp.mkdirs();
            if (ra.pidFile.exists()) ra.pidFile.delete();
            String iface = ifaceEdit.getText().toString().trim();
            String ip = ipEdit.getText().toString().trim();
            String fw = fwSelected;
            boolean loop = loopCheck.isChecked();
            boolean verbose = verboseCheck.isChecked();

            StringBuilder cmd = new StringBuilder();
            cmd.append("cd ").append(RootShell.quote(ra.app.getAbsolutePath()))
                    .append(" && export LD_LIBRARY_PATH=").append(RootShell.quote(ra.pythonLib()))
                    .append(" PYTHONHOME=").append(RootShell.quote(ra.pythonHome()))
                    .append(" PYTHONDONTWRITEBYTECODE=1")
                    .append(" TMPDIR=").append(RootShell.quote(ra.tmp.getAbsolutePath()))
                    .append(" HOME=").append(RootShell.quote(ra.work.getAbsolutePath()))
                    .append(" PATH=/system/bin:/system/xbin:/product/bin")
                    .append(" && echo $$ > ").append(RootShell.quote(ra.pidFile.getAbsolutePath()))
                    .append(" && exec ").append(RootShell.quote(ra.pythonBin.getAbsolutePath()))
                    .append(" -u blu_autoload.py --iface ").append(RootShell.quote(iface))
                    .append(" --target-ip ").append(RootShell.quote(ip))
                    .append(" --firmware ").append(RootShell.quote(fw));
            if (loop) cmd.append(" --loop");
            if (verbose) cmd.append(" -v");

            stopRequested = false;
            successSeen = false;
            stopScheduled = false;
            proc = RootShell.start(cmd.toString());
            running = true;
            statusText.setText("Running exploit...");
            stopBtn.setEnabled(true);
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            if (wakeLock != null && !wakeLock.isHeld()) {
                wakeLock.acquire(60L * 60L * 1000L);
            }
            appendLog("[*] " + cmd);

            final Process p = proc;
            readerThread = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        appendLog(line);
                        if (line.contains("*** done: all payloads pushed ***")) {
                            successSeen = true;
                            if (loop && !stopScheduled) {
                                stopScheduled = true;
                                ui.postDelayed(() -> {
                                    if (running && !stopRequested && successSeen) {
                                        appendLog("[*] Success detected, stopping loop.");
                                        stopRootProcess(false);
                                    }
                                }, 800);
                            }
                        }
                    }
                } catch (IOException ignored) {}
                int exit = -1;
                try { exit = p.waitFor(); } catch (Exception ignored) {}
                final int code = exit;
                ui.post(() -> onProcessExit(p, code));
            }, "exploit-output");
            readerThread.start();
        } catch (Exception e) {
            appendLog("[!] Failed to start exploit: " + e.getMessage());
            statusText.setText("Start failed");
            running = false;
            stopBtn.setEnabled(false);
            runBtn.setEnabled(true);
            updateBtn.setEnabled(true);
            restoreBtn.setEnabled(true);
            clearKeepAwake();
        }
    }

    private void stopRootProcess(boolean userRequested) {
        if (userRequested) {
            stopRequested = true;
            appendLog("[*] Stopping exploit...");
        }
        final Process p = proc;
        io.execute(() -> {
            // Kill direct child first (exploit.py), then the Python parent.
            // Toybox pkill requires a pattern, hence '.*'.
            String stopCmd = "P=$(cat " + RootShell.quote(ra.pidFile.getAbsolutePath())
                    + " 2>/dev/null); if [ -n \"$P\" ]; then "
                    + "pkill -TERM -P \"$P\" '.*' 2>/dev/null; "
                    + "kill -TERM \"$P\" 2>/dev/null; fi; true";
            RootShell.run(stopCmd, 5000);
            if (p != null) {
                try { p.destroy(); } catch (Exception ignored) {}
            }
        });
    }

    private void onStopClicked() {
        if (!running) return;
        stopBtn.setEnabled(false);
        statusText.setText("Stopping...");
        stopRootProcess(true);
    }

    private void onProcessExit(Process p, int code) {
        if (proc != p && proc != null) return;
        running = false;
        proc = null;
        clearKeepAwake();
        stopBtn.setEnabled(false);
        runBtn.setEnabled(prepared);
        updateBtn.setEnabled(prepared);
        restoreBtn.setEnabled(prepared);
        if (stopRequested) {
            statusText.setText("Stopped");
        } else if (successSeen) {
            statusText.setText("Success — payloads pushed");
        } else if (code == 0) {
            statusText.setText("Finished");
        } else {
            statusText.setText("Exited (code " + code + ")");
        }
    }

    private void clearKeepAwake() {
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (wakeLock != null && wakeLock.isHeld()) {
            try { wakeLock.release(); } catch (Exception ignored) {}
        }
    }

    private void onUpdateClicked() {
        if (running) {
            toast("Stop the exploit first");
            return;
        }
        if (!prepared) {
            toast("Runtime is still preparing");
            return;
        }
        saveUpdatePrefs();
        String repo = repoEdit.getText().toString().trim();
        String ref = refEdit.getText().toString().trim();
        updateBtn.setEnabled(false);
        runBtn.setEnabled(false);
        restoreBtn.setEnabled(false);
        statusText.setText("Updating exploit...");
        appendLog("[*] Checking update " + repo + "@" + ref + " ...");
        io.execute(() -> {
            try {
                Updater.update(this, ra, repo, ref, this::appendLog);
                ui.post(() -> {
                    statusText.setText("Ready");
                    refreshSourceLine();
                    runBtn.setEnabled(true);
                    updateBtn.setEnabled(true);
                    restoreBtn.setEnabled(true);
                });
            } catch (Exception e) {
                appendLog("[!] Update failed: " + e.getMessage());
                ui.post(() -> {
                    statusText.setText("Update failed");
                    runBtn.setEnabled(true);
                    updateBtn.setEnabled(true);
                    restoreBtn.setEnabled(true);
                });
            }
        });
    }

    private void onRestoreClicked() {
        if (running) {
            toast("Stop the exploit first");
            return;
        }
        if (!prepared) return;
        updateBtn.setEnabled(false);
        runBtn.setEnabled(false);
        restoreBtn.setEnabled(false);
        statusText.setText("Restoring bundled exploit...");
        io.execute(() -> {
            try {
                Updater.restoreBundled(this, ra, this::appendLog);
                ui.post(() -> {
                    statusText.setText("Ready");
                    refreshSourceLine();
                    runBtn.setEnabled(true);
                    updateBtn.setEnabled(true);
                    restoreBtn.setEnabled(true);
                });
            } catch (Exception e) {
                appendLog("[!] Restore failed: " + e.getMessage());
                ui.post(() -> {
                    statusText.setText("Restore failed");
                    runBtn.setEnabled(true);
                    updateBtn.setEnabled(true);
                    restoreBtn.setEnabled(true);
                });
            }
        });
    }

    @Override
    protected void onDestroy() {
        if (running) stopRootProcess(true);
        if (wakeLock != null && wakeLock.isHeld()) {
            try { wakeLock.release(); } catch (Exception ignored) {}
        }
        io.shutdownNow();
        super.onDestroy();
    }
}
