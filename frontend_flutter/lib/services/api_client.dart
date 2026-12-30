import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../models/api_models.dart';

class EthiGuardApiClient {
  EthiGuardApiClient({this.baseUrl = 'http://127.0.0.1:8000/api'});

  final String baseUrl;
  String? _token;

  String? get token => _token;
  bool get isAuthenticated => _token != null && _token!.isNotEmpty;

  Map<String, String> _headers({bool jsonBody = true}) {
    final map = <String, String>{};
    if (jsonBody) map['Content-Type'] = 'application/json';
    if (_token != null) map['Authorization'] = 'Bearer $_token';
    return map;
  }

  Future<Map<String, dynamic>> _handle(http.Response resp) async {
    final body = resp.body.isNotEmpty
        ? jsonDecode(resp.body) as Map<String, dynamic>
        : <String, dynamic>{};
    if (resp.statusCode >= 200 && resp.statusCode < 300) {
      return body;
    }
    throw Exception(body['detail'] ?? 'Request failed (${resp.statusCode})');
  }

  Future<UserProfile> login(String identifier, String password) async {
    final resp = await http.post(
      Uri.parse('$baseUrl/auth/login'),
      headers: _headers(),
      body: jsonEncode({'identifier': identifier, 'password': password}),
    );
    final data = await _handle(resp);
    _token = data['access_token'] as String;
    return UserProfile.fromJson(data['user'] as Map<String, dynamic>);
  }

  Future<UserProfile> register(
      String username, String email, String password) async {
    final resp = await http.post(
      Uri.parse('$baseUrl/auth/register'),
      headers: _headers(),
      body: jsonEncode({
        'username': username,
        'email': email,
        'password': password,
      }),
    );
    final data = await _handle(resp);
    _token = data['access_token'] as String;
    return UserProfile.fromJson(data['user'] as Map<String, dynamic>);
  }

  void logout() => _token = null;

  Future<Map<String, dynamic>> getDashboardSummary() async {
    final resp = await http.get(
      Uri.parse('$baseUrl/dashboard/summary'),
      headers: _headers(jsonBody: false),
    );
    return _handle(resp);
  }

  Future<String> startUrlScan({
    required String url,
    required bool authorizationConfirmed,
    required Map<String, dynamic> config,
  }) async {
    final resp = await http.post(
      Uri.parse('$baseUrl/scans/url'),
      headers: _headers(),
      body: jsonEncode({
        'url': url,
        'authorization_confirmed': authorizationConfirmed,
        'config': config,
      }),
    );
    final data = await _handle(resp);
    return data['scan_id'] as String;
  }

  Future<String> startZipScan({
    required String filename,
    required Uint8List bytes,
    required Map<String, dynamic> config,
  }) async {
    final req = http.MultipartRequest('POST', Uri.parse('$baseUrl/scans/zip'));
    if (_token != null) req.headers['Authorization'] = 'Bearer $_token';
    req.fields['config_json'] = jsonEncode(config);
    req.files.add(http.MultipartFile.fromBytes('file', bytes, filename: filename));
    final streamed = await req.send();
    final resp = await http.Response.fromStream(streamed);
    final data = await _handle(resp);
    return data['scan_id'] as String;
  }

  Future<Map<String, dynamic>> getScanLogs(String scanId) async {
    final resp = await http.get(
      Uri.parse('$baseUrl/scans/$scanId/logs'),
      headers: _headers(jsonBody: false),
    );
    return _handle(resp);
  }

  Future<Map<String, dynamic>> getScanBundle(String scanId) async {
    final resp = await http.get(
      Uri.parse('$baseUrl/scans/$scanId'),
      headers: _headers(jsonBody: false),
    );
    return _handle(resp);
  }

  Future<List<ScanSummary>> listScans({String? search, String? type}) async {
    final params = <String, String>{};
    if (search != null && search.trim().isNotEmpty) params['search'] = search;
    if (type != null && type.isNotEmpty) params['target_type'] = type;
    final uri = Uri.parse('$baseUrl/scans').replace(queryParameters: params);
    final resp = await http.get(uri, headers: _headers(jsonBody: false));
    final data = await _handle(resp);
    final list = (data['scans'] as List<dynamic>? ?? []);
    return list
        .map((e) => ScanSummary.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  Future<void> deleteScan(String scanId) async {
    final resp = await http.delete(
      Uri.parse('$baseUrl/scans/$scanId'),
      headers: _headers(jsonBody: false),
    );
    await _handle(resp);
  }

  Future<Map<String, dynamic>> getAiStatus() async {
    final resp = await http.get(
      Uri.parse('$baseUrl/ai/status'),
      headers: _headers(jsonBody: false),
    );
    return _handle(resp);
  }

  Future<Uint8List> downloadReportBytes(String scanId, String format) async {
    final resp = await http.get(
      Uri.parse('$baseUrl/reports/$scanId/$format'),
      headers: _headers(jsonBody: false),
    );
    if (resp.statusCode != 200) {
      throw Exception('Failed to download $format report (${resp.statusCode})');
    }
    return resp.bodyBytes;
  }
}
