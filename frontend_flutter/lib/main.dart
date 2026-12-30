import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import 'models/api_models.dart';
import 'services/api_client.dart';
import 'theme/app_theme.dart';

void main() {
  runApp(const EthiGuardApp());
}

class EthiGuardApp extends StatelessWidget {
  const EthiGuardApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ETHIGUARD – Automated Web Security',
      debugShowCheckedModeBanner: false,
      theme: EthiGuardTheme.darkTheme(),
      home: const RootController(),
    );
  }
}

class RootController extends StatefulWidget {
  const RootController({super.key});

  @override
  State<RootController> createState() => _RootControllerState();
}

class _RootControllerState extends State<RootController> {
  final EthiGuardApiClient api = EthiGuardApiClient();
  UserProfile? user;
  bool showAuth = false;

  @override
  Widget build(BuildContext context) {
    if (user != null) {
      return AppShell(
        api: api,
        user: user!,
        onLogout: () {
          api.logout();
          setState(() {
            user = null;
            showAuth = false;
          });
        },
      );
    }
    if (showAuth) {
      return AuthScreen(
        api: api,
        onAuthenticated: (u) => setState(() => user = u),
        onBack: () => setState(() => showAuth = false),
      );
    }
    return LandingScreen(onGetStarted: () => setState(() => showAuth = true));
  }
}

class LandingScreen extends StatelessWidget {
  const LandingScreen({super.key, required this.onGetStarted});
  final VoidCallback onGetStarted;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(28),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 980),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Row(
                  children: [
                    Icon(Icons.verified_user, color: EthiGuardTheme.cyan, size: 32),
                    SizedBox(width: 10),
                    Text(
                      'ETHIGUARD',
                      style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800, letterSpacing: 2),
                    ),
                  ],
                ),
                const SizedBox(height: 28),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(32),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'AI-Powered Automated Web Security Platform',
                          style: TextStyle(fontSize: 32, fontWeight: FontWeight.bold, height: 1.2),
                        ),
                        const SizedBox(height: 14),
                        const Text(
                          'Automates authorized reconnaissance, isolated ZIP static code analysis, '
                          'machine learning vulnerability detection, non-destructive validation, '
                          'CVSS risk scoring, and PDF/HTML/JSON report generation.',
                          style: TextStyle(color: EthiGuardTheme.textMuted, fontSize: 16),
                        ),
                        const SizedBox(height: 24),
                        ElevatedButton.icon(
                          style: ElevatedButton.styleFrom(
                            backgroundColor: EthiGuardTheme.cyan,
                            foregroundColor: EthiGuardTheme.bg,
                            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
                          ),
                          onPressed: onGetStarted,
                          icon: const Icon(Icons.security),
                          label: const Text('Get Started', style: TextStyle(fontWeight: FontWeight.bold)),
                        ),
                        const SizedBox(height: 18),
                        const Text(
                          'Authorized testing only. SSRF protection blocks private/loopback IPs. '
                          'Uploaded source archives are never executed.',
                          style: TextStyle(color: EthiGuardTheme.medium, fontSize: 13),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class AuthScreen extends StatefulWidget {
  const AuthScreen({
    super.key,
    required this.api,
    required this.onAuthenticated,
    required this.onBack,
  });

  final EthiGuardApiClient api;
  final ValueChanged<UserProfile> onAuthenticated;
  final VoidCallback onBack;

  @override
  State<AuthScreen> createState() => _AuthScreenState();
}

class _AuthScreenState extends State<AuthScreen> {
  bool isRegister = false;
  bool loading = false;
  String? error;
  final idCtrl = TextEditingController();
  final emailCtrl = TextEditingController();
  final pwCtrl = TextEditingController();

  Future<void> _submit() async {
    setState(() {
      loading = true;
      error = null;
    });
    try {
      final profile = isRegister
          ? await widget.api.register(idCtrl.text.trim(), emailCtrl.text.trim(), pwCtrl.text)
          : await widget.api.login(idCtrl.text.trim(), pwCtrl.text);
      widget.onAuthenticated(profile);
    } catch (e) {
      setState(() => error = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Card(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(isRegister ? 'Create Analyst Account' : 'ETHIGUARD Sign In',
                      style: const TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
                  const SizedBox(height: 16),
                  if (error != null)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 12),
                      child: Text(error!, style: const TextStyle(color: EthiGuardTheme.critical)),
                    ),
                  TextField(
                    controller: idCtrl,
                    decoration: InputDecoration(labelText: isRegister ? 'Username' : 'Username or Email'),
                  ),
                  const SizedBox(height: 12),
                  if (isRegister) ...[
                    TextField(controller: emailCtrl, decoration: const InputDecoration(labelText: 'Email')),
                    const SizedBox(height: 12),
                  ],
                  TextField(
                    controller: pwCtrl,
                    obscureText: true,
                    decoration: const InputDecoration(labelText: 'Password'),
                  ),
                  const SizedBox(height: 18),
                  SizedBox(
                    width: double.infinity,
                    child: ElevatedButton(
                      style: ElevatedButton.styleFrom(
                        backgroundColor: EthiGuardTheme.cyan,
                        foregroundColor: EthiGuardTheme.bg,
                        padding: const EdgeInsets.symmetric(vertical: 14),
                      ),
                      onPressed: loading ? null : _submit,
                      child: Text(loading ? 'Please wait...' : (isRegister ? 'Register' : 'Sign In')),
                    ),
                  ),
                  TextButton(
                    onPressed: () => setState(() => isRegister = !isRegister),
                    child: Text(isRegister ? 'Already have an account? Sign in' : 'Need an account? Register'),
                  ),
                  TextButton(onPressed: widget.onBack, child: const Text('Back')),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class AppShell extends StatefulWidget {
  const AppShell({
    super.key,
    required this.api,
    required this.user,
    required this.onLogout,
  });

  final EthiGuardApiClient api;
  final UserProfile user;
  final VoidCallback onLogout;

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  int selectedIndex = 0;
  String? activeScanId;

  void openScanProgress(String scanId) => setState(() {
        activeScanId = scanId;
        selectedIndex = 3;
      });

  void openScanResults(String scanId) => setState(() {
        activeScanId = scanId;
        selectedIndex = 4;
      });

  @override
  Widget build(BuildContext context) {
    final pages = [
      DashboardView(api: widget.api, onOpenScan: openScanResults, onTrackScan: openScanProgress),
      NewScanView(api: widget.api, onScanStarted: openScanProgress),
      HistoryView(api: widget.api, onOpenScan: openScanResults, onTrackScan: openScanProgress),
      ScanProgressView(api: widget.api, scanId: activeScanId, onCompleted: openScanResults),
      ScanResultsView(api: widget.api, scanId: activeScanId),
    ];

    return Scaffold(
      appBar: AppBar(
        title: const Text('ETHIGUARD – Automated Web Security'),
        actions: [
          Center(child: Text(widget.user.username, style: const TextStyle(color: EthiGuardTheme.cyan))),
          const SizedBox(width: 12),
          TextButton.icon(
            onPressed: widget.onLogout,
            icon: const Icon(Icons.logout, size: 18),
            label: const Text('Logout'),
          ),
          const SizedBox(width: 10),
        ],
      ),
      body: Row(
        children: [
          NavigationRail(
            backgroundColor: const Color(0xFF0B1526),
            selectedIndex: selectedIndex > 2 ? 2 : selectedIndex,
            onDestinationSelected: (idx) => setState(() => selectedIndex = idx),
            labelType: NavigationRailLabelType.all,
            destinations: const [
              NavigationRailDestination(icon: Icon(Icons.dashboard), label: Text('Dashboard')),
              NavigationRailDestination(icon: Icon(Icons.add_moderator), label: Text('New Scan')),
              NavigationRailDestination(icon: Icon(Icons.history), label: Text('History')),
            ],
          ),
          const VerticalDivider(width: 1, color: EthiGuardTheme.border),
          Expanded(child: pages[selectedIndex]),
        ],
      ),
    );
  }
}

class DashboardView extends StatelessWidget {
  const DashboardView({
    super.key,
    required this.api,
    required this.onOpenScan,
    required this.onTrackScan,
  });

  final EthiGuardApiClient api;
  final ValueChanged<String> onOpenScan;
  final ValueChanged<String> onTrackScan;

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<Map<String, dynamic>>(
      future: api.getDashboardSummary(),
      builder: (context, snap) {
        if (snap.connectionState == ConnectionState.waiting) {
          return const Center(child: CircularProgressIndicator());
        }
        if (snap.hasError) {
          return Center(child: Text('Error: ${snap.error}', style: const TextStyle(color: EthiGuardTheme.critical)));
        }
        final data = snap.data!;
        final stats = DashboardStats.fromJson(data['stats'] as Map<String, dynamic>);
        final recent = (data['recent_scans'] as List<dynamic>? ?? [])
            .map((e) => ScanSummary.fromJson(e as Map<String, dynamic>))
            .toList();

        return ListView(
          padding: const EdgeInsets.all(20),
          children: [
            Wrap(
              spacing: 12,
              runSpacing: 12,
              children: [
                _kpi('Total Scans', stats.totalScans, EthiGuardTheme.textPrimary),
                _kpi('Completed', stats.completedScans, EthiGuardTheme.success),
                _kpi('Running', stats.runningScans, EthiGuardTheme.cyan),
                _kpi('Total Vulns', stats.totalVulnerabilities, EthiGuardTheme.textPrimary),
                _kpi('Critical', stats.criticalFindings, EthiGuardTheme.critical),
                _kpi('High', stats.highFindings, EthiGuardTheme.high),
                _kpi('Medium', stats.mediumFindings, EthiGuardTheme.medium),
                _kpi('Low', stats.lowFindings, EthiGuardTheme.low),
              ],
            ),
            const SizedBox(height: 20),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('Recent Scanning Activity',
                        style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                    const SizedBox(height: 12),
                    if (recent.isEmpty)
                      const Text('No scans found yet. Start a URL or ZIP scan.',
                          style: TextStyle(color: EthiGuardTheme.textMuted))
                    else
                      ...recent.map((s) => ListTile(
                            title: Text(s.displayName),
                            subtitle: Text('${s.targetType.toUpperCase()} • ${s.status} • ${s.totalFindings} findings'),
                            trailing: TextButton(
                              onPressed: () => s.status == 'completed' ? onOpenScan(s.id) : onTrackScan(s.id),
                              child: Text(s.status == 'completed' ? 'Results' : 'Progress'),
                            ),
                          )),
                  ],
                ),
              ),
            ),
          ],
        );
      },
    );
  }

  Widget _kpi(String label, int val, Color color) => SizedBox(
        width: 155,
        child: Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(label.toUpperCase(),
                    style: const TextStyle(fontSize: 11, color: EthiGuardTheme.textMuted)),
                const SizedBox(height: 6),
                Text('$val', style: TextStyle(fontSize: 26, fontWeight: FontWeight.bold, color: color)),
              ],
            ),
          ),
        ),
      );
}

class NewScanView extends StatefulWidget {
  const NewScanView({super.key, required this.api, required this.onScanStarted});
  final EthiGuardApiClient api;
  final ValueChanged<String> onScanStarted;

  @override
  State<NewScanView> createState() => _NewScanViewState();
}

class _NewScanViewState extends State<NewScanView> {
  final urlCtrl = TextEditingController();
  bool authConfirmed = false;
  bool submitting = false;
  String? error;

  Future<void> _startUrl() async {
    setState(() {
      submitting = true;
      error = null;
    });
    try {
      final id = await widget.api.startUrlScan(
        url: urlCtrl.text.trim(),
        authorizationConfirmed: authConfirmed,
        config: {
          'reconnaissance': true,
          'technology_detection': true,
          'header_analysis': true,
          'ai_detection': true,
          'safe_validation': true,
          'nmap_enabled': false,
        },
      );
      widget.onScanStarted(id);
    } catch (e) {
      setState(() => error = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) setState(() => submitting = false);
    }
  }

  Future<void> _pickAndScanZip() async {
    final result = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: ['zip'],
      withData: true,
    );
    if (result == null || result.files.isEmpty) return;
    final file = result.files.first;
    if (file.bytes == null) return;
    setState(() {
      submitting = true;
      error = null;
    });
    try {
      final id = await widget.api.startZipScan(
        filename: file.name,
        bytes: file.bytes!,
        config: {
          'source_code_analysis': true,
          'dependency_analysis': true,
          'ai_detection': true,
          'safe_validation': true,
        },
      );
      widget.onScanStarted(id);
    } catch (e) {
      setState(() => error = e.toString().replaceFirst('Exception: ', ''));
    } finally {
      if (mounted) setState(() => submitting = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        if (error != null)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Text(error!, style: const TextStyle(color: EthiGuardTheme.critical)),
            ),
          ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Option 1: Authorized Live Website URL Scan',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 12),
                TextField(
                  controller: urlCtrl,
                  decoration: const InputDecoration(labelText: 'Target URL (https://example.com)'),
                ),
                CheckboxListTile(
                  value: authConfirmed,
                  onChanged: (v) => setState(() => authConfirmed = v ?? false),
                  title: const Text('I confirm explicit authorization to assess this target.'),
                  controlAffinity: ListTileControlAffinity.leading,
                ),
                ElevatedButton.icon(
                  onPressed: submitting ? null : _startUrl,
                  icon: const Icon(Icons.radar),
                  label: const Text('Start Live URL Scan'),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Option 2: Offline Source Code ZIP Scan',
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                const Text('Safely validated & extracted in isolation. Uploaded code is never executed.',
                    style: TextStyle(color: EthiGuardTheme.textMuted)),
                const SizedBox(height: 12),
                OutlinedButton.icon(
                  onPressed: submitting ? null : _pickAndScanZip,
                  icon: const Icon(Icons.upload_file),
                  label: const Text('Select .zip Archive & Start Analysis'),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class ScanProgressView extends StatefulWidget {
  const ScanProgressView({
    super.key,
    required this.api,
    required this.scanId,
    required this.onCompleted,
  });

  final EthiGuardApiClient api;
  final String? scanId;
  final ValueChanged<String> onCompleted;

  @override
  State<ScanProgressView> createState() => _ScanProgressViewState();
}

class _ScanProgressViewState extends State<ScanProgressView> {
  Timer? timer;
  Map<String, dynamic>? statusData;

  @override
  void initState() {
    super.initState();
    _poll();
    timer = Timer.periodic(const Duration(seconds: 1), (_) => _poll());
  }

  @override
  void dispose() {
    timer?.cancel();
    super.dispose();
  }

  Future<void> _poll() async {
    if (widget.scanId == null) return;
    try {
      final data = await widget.api.getScanLogs(widget.scanId!);
      if (!mounted) return;
      setState(() => statusData = data);
      if (data['status'] == 'completed' || data['status'] == 'failed') {
        timer?.cancel();
      }
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    if (widget.scanId == null) {
      return const Center(child: Text('No active scan selected.'));
    }
    final pct = ((statusData?['progress_pct'] ?? 0) as num).toDouble() / 100.0;
    final logs = (statusData?['logs'] as List<dynamic>? ?? []);
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Scan #${widget.scanId} – ${statusData?['stage_label'] ?? 'Queued'}',
                    style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
                const SizedBox(height: 12),
                LinearProgressIndicator(value: pct, minHeight: 10),
                const SizedBox(height: 12),
                if (statusData?['status'] == 'completed')
                  ElevatedButton(
                    onPressed: () => widget.onCompleted(widget.scanId!),
                    child: const Text('Open Results Dashboard'),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Backend Logs', style: TextStyle(fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                ...logs.map((l) => Text('[${l['level']}] ${l['message']}',
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12))),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class ScanResultsView extends StatelessWidget {
  const ScanResultsView({super.key, required this.api, required this.scanId});
  final EthiGuardApiClient api;
  final String? scanId;

  @override
  Widget build(BuildContext context) {
    if (scanId == null) return const Center(child: Text('Select a scan from History.'));
    return FutureBuilder<Map<String, dynamic>>(
      future: api.getScanBundle(scanId!),
      builder: (context, snap) {
        if (!snap.hasData) return const Center(child: CircularProgressIndicator());
        final scan = snap.data!['scan'] as Map<String, dynamic>;
        final findings = (snap.data!['findings'] as List<dynamic>? ?? [])
            .map((e) => VulnerabilityFinding.fromJson(e as Map<String, dynamic>))
            .toList();

        return ListView(
          padding: const EdgeInsets.all(20),
          children: [
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('${scan['display_name']} (Risk: ${scan['overall_risk_score']}/100)',
                        style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
                    const SizedBox(height: 4),
                    Text('Total: ${findings.length} • Confirmed: ${scan['confirmed_count']} • Suspected: ${scan['suspected_count']}',
                        style: const TextStyle(color: EthiGuardTheme.textMuted)),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
            ...findings.map((f) => Card(
                  child: ExpansionTile(
                    leading: Chip(
                      label: Text(f.severity, style: const TextStyle(fontSize: 11)),
                      backgroundColor: EthiGuardTheme.severityColor(f.severity).withOpacity(0.22),
                    ),
                    title: Text(f.title),
                    subtitle: Text('${f.affectedLocation}${f.lineNumber != null ? ':${f.lineNumber}' : ''} • ${f.validationStatus}'),
                    childrenPadding: const EdgeInsets.all(16),
                    children: [
                      Align(alignment: Alignment.centerLeft, child: Text('Description: ${f.description}')),
                      const SizedBox(height: 8),
                      Align(alignment: Alignment.centerLeft, child: Text('Evidence: ${f.evidence}')),
                      const SizedBox(height: 8),
                      Align(alignment: Alignment.centerLeft, child: Text('Remediation: ${f.remediation}')),
                    ],
                  ),
                )),
          ],
        );
      },
    );
  }
}

class HistoryView extends StatelessWidget {
  const HistoryView({
    super.key,
    required this.api,
    required this.onOpenScan,
    required this.onTrackScan,
  });

  final EthiGuardApiClient api;
  final ValueChanged<String> onOpenScan;
  final ValueChanged<String> onTrackScan;

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<List<ScanSummary>>(
      future: api.listScans(),
      builder: (context, snap) {
        if (!snap.hasData) return const Center(child: CircularProgressIndicator());
        final scans = snap.data!;
        if (scans.isEmpty) {
          return const Center(child: Text('No scan history yet.'));
        }
        return ListView.builder(
          padding: const EdgeInsets.all(20),
          itemCount: scans.length,
          itemBuilder: (context, i) {
            final s = scans[i];
            return Card(
              child: ListTile(
                title: Text(s.displayName),
                subtitle: Text('${s.targetType.toUpperCase()} • ${s.status} • Risk ${s.overallRiskScore} • ${s.totalFindings} findings'),
                trailing: TextButton(
                  onPressed: () => s.status == 'completed' ? onOpenScan(s.id) : onTrackScan(s.id),
                  child: Text(s.status == 'completed' ? 'Results' : 'Track'),
                ),
              ),
            );
          },
        );
      },
    );
  }
}
