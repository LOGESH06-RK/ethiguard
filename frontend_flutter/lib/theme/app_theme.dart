import 'package:flutter/material.dart';

class EthiGuardTheme {
  static const Color bg = Color(0xFF060D19);
  static const Color surface = Color(0xFF0F1C31);
  static const Color surfaceAlt = Color(0xFF142540);
  static const Color border = Color(0xFF1D3454);
  static const Color cyan = Color(0xFF22D3EE);
  static const Color blue = Color(0xFF3B82F6);
  static const Color textPrimary = Color(0xFFE6EEF9);
  static const Color textMuted = Color(0xFF8EA5C4);

  static const Color critical = Color(0xFFEF4444);
  static const Color high = Color(0xFFF97316);
  static const Color medium = Color(0xFFF59E0B);
  static const Color low = Color(0xFF38BDF8);
  static const Color info = Color(0xFF64748B);
  static const Color success = Color(0xFF10B981);

  static ThemeData darkTheme() {
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      scaffoldBackgroundColor: bg,
      colorScheme: const ColorScheme.dark(
        primary: cyan,
        secondary: blue,
        surface: surface,
        onSurface: textPrimary,
        error: critical,
      ),
      cardTheme: CardThemeData(
        color: surface,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: border),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: const Color(0xFF091323),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: border),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: border),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: cyan),
        ),
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: Color(0xFF0B1526),
        foregroundColor: textPrimary,
        elevation: 0,
      ),
    );
  }

  static Color severityColor(String severity) {
    switch (severity) {
      case 'Critical':
        return critical;
      case 'High':
        return high;
      case 'Medium':
        return medium;
      case 'Low':
        return low;
      default:
        return info;
    }
  }
}
