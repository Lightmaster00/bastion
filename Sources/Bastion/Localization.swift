import Foundation

/// Interface language, taken from the system language (Settings › General › Language & Region).
enum Lang: String {
    case en, fr, es, de, ja

    static let current: Lang = {
        for identifier in Locale.preferredLanguages {
            let code = Locale(identifier: identifier).language.languageCode?.identifier
                ?? String(identifier.prefix(2))
            if let lang = Lang(rawValue: code) { return lang }
        }
        return .en
    }()
}

func tr(_ en: String, _ fr: String, _ es: String, _ de: String, _ ja: String) -> String {
    switch Lang.current {
    case .en: return en
    case .fr: return fr
    case .es: return es
    case .de: return de
    case .ja: return ja
    }
}

/// Every interface string.
enum S {
    static var ok: String { "OK" }
    static var alertHeader: String { tr("Bastion stopped to ask", "Bastion te demande", "Bastion te pregunta", "Bastion fragt nach", "Bastion からの確認") }
    static var allGood: String { tr("All good", "Tout va bien", "Todo bien", "Alles gut", "問題なし") }
    static var autoUpdates: String { tr("Check for Bastion updates automatically", "Rechercher les mises à jour de Bastion automatiquement", "Buscar actualizaciones de Bastion", "Automatisch nach Bastion-Updates suchen", "Bastion のアップデートを自動確認") }
    static var cFileVaultOff: String { tr("Your disk isn't encrypted: anyone holding your Mac can read it.", "Ton disque n'est pas chiffré : quiconque a ton Mac peut le lire.", "Tu disco no está cifrado.", "Deine Festplatte ist nicht verschlüsselt.", "ディスクが暗号化されていません。") }
    static var cFileVaultOn: String { tr("Your disk is encrypted.", "Ton disque est chiffré.", "Tu disco está cifrado.", "Deine Festplatte ist verschlüsselt.", "ディスクは暗号化されています。") }
    static var cFirewall: String { tr("Firewall", "Coupe-feu", "Cortafuegos", "Firewall", "ファイアウォール") }
    static var cFirewallOff: String { tr("Incoming connections aren't filtered.", "Les connexions entrantes ne sont pas filtrées.", "Las conexiones entrantes no se filtran.", "Eingehende Verbindungen werden nicht gefiltert.", "受信接続がフィルタされていません。") }
    static var cFirewallOn: String { tr("Incoming connections are filtered.", "Les connexions entrantes sont filtrées.", "Las conexiones entrantes se filtran.", "Eingehende Verbindungen werden gefiltert.", "受信接続はフィルタされています。") }
    static var cGatekeeperOff: String { tr("Apps from anywhere can run without a check.", "Les apps de n'importe où peuvent s'ouvrir sans vérification.", "Cualquier app puede abrirse sin comprobación.", "Apps jeder Herkunft starten ohne Prüfung.", "どこからのアプリも確認なしで起動します。") }
    static var cGatekeeperOn: String { tr("Apps are checked before they first open.", "Les apps sont vérifiées à leur première ouverture.", "Las apps se comprueban al abrirse.", "Apps werden beim ersten Öffnen geprüft.", "初回起動時にアプリを確認します。") }
    static var cSIP: String { tr("System Integrity Protection", "Protection de l'intégrité du système", "Protección de integridad del sistema", "Systemintegritätsschutz", "システム整合性保護") }
    static var cSIPOff: String { tr("macOS's own files aren't protected. Turn it back on from Recovery.", "Les fichiers de macOS ne sont pas protégés. Réactive-la depuis la récupération.", "Los archivos de macOS no están protegidos.", "macOS-Dateien sind ungeschützt.", "macOS のファイルが保護されていません。") }
    static var cSIPOn: String { tr("macOS's own files are protected.", "Les fichiers de macOS sont protégés.", "Los archivos de macOS están protegidos.", "macOS-Dateien sind geschützt.", "macOS のファイルは保護されています。") }
    static var cUpdates: String { tr("Security updates", "Mises à jour de sécurité", "Actualizaciones de seguridad", "Sicherheitsupdates", "セキュリティアップデート") }
    static var cUpdatesOff: String { tr("Security responses and system files don't install automatically.", "Les réponses de sécurité et fichiers système ne s'installent pas automatiquement.", "Las respuestas de seguridad no se instalan solas.", "Sicherheitsupdates werden nicht automatisch installiert.", "セキュリティ対応が自動インストールされません。") }
    static var cUpdatesOn: String { tr("Security responses install automatically.", "Les réponses de sécurité s'installent automatiquement.", "Las respuestas de seguridad se instalan solas.", "Sicherheitsupdates werden automatisch installiert.", "セキュリティ対応は自動でインストールされます。") }
    static var cXProtectMissing: String { tr("XProtect rules not found.", "Règles XProtect introuvables.", "No se encontraron reglas de XProtect.", "XProtect-Regeln nicht gefunden.", "XProtect のルールが見つかりません。") }
    static var cancel: String { tr("Cancel", "Annuler", "Cancelar", "Abbrechen", "キャンセル") }
    static var checkUpdates: String { tr("Check for Updates…", "Rechercher des mises à jour…", "Buscar actualizaciones…", "Nach Updates suchen …", "アップデートを確認…") }
    static var deleteFailed: String { tr("Couldn't delete it", "Impossible de le supprimer", "No se pudo eliminar", "Konnte nicht gelöscht werden", "削除できませんでした") }
    static var deleteForever: String { tr("Delete", "Supprimer", "Eliminar", "Löschen", "削除") }
    static var deleteForeverConfirm: String { tr("Delete this item for good?", "Supprimer définitivement cet élément ?", "¿Eliminar este elemento para siempre?", "Dieses Objekt endgültig löschen?", "この項目を完全に削除しますか？") }
    static var fix: String { tr("Fix…", "Corriger…", "Corregir…", "Beheben …", "修正…") }
    static var fullDiskAccess: String { tr("Open Full Disk Access…", "Ouvrir Accès complet au disque…", "Abrir Acceso total al disco…", "Festplattenvollzugriff öffnen …", "フルディスクアクセスを開く…") }
    static var fullDiskHint: String { tr("Give Bastion Full Disk Access so scans can read every folder (Mail, Safari…).", "Donne l'accès complet au disque à Bastion pour qu'il analyse tous les dossiers (Mail, Safari…).", "Da Acceso total al disco a Bastion para analizar todas las carpetas.", "Gib Bastion Festplattenvollzugriff, damit es alle Ordner prüfen kann.", "すべてのフォルダを検査するにはフルディスクアクセスを許可してください。") }
    static var fullScan: String { tr("Full Scan", "Analyse complète", "Análisis completo", "Vollständiger Scan", "フルスキャン") }
    static var kBrowserExtensions: String { tr("Browser extensions", "Extensions de navigateur", "Extensiones del navegador", "Browser-Erweiterungen", "ブラウザ拡張機能") }
    static var kCron: String { tr("Scheduled jobs (cron)", "Tâches planifiées (cron)", "Tareas programadas (cron)", "Geplante Aufgaben (cron)", "定期実行（cron）") }
    static var kLaunchAgents: String { tr("Launch agents", "Agents de lancement", "Agentes de inicio", "Startagenten", "起動エージェント") }
    static var kLaunchDaemons: String { tr("Launch daemons", "Démons de lancement", "Daemons de inicio", "Start-Daemons", "起動デーモン") }
    static var kLoginItems: String { tr("Login items", "Ouverture", "Ítems de inicio", "Anmeldeobjekte", "ログイン項目") }
    static var kProfiles: String { tr("Configuration profiles", "Profils de configuration", "Perfiles de configuración", "Konfigurationsprofile", "構成プロファイル") }
    static var kSystemExtensions: String { tr("System extensions", "Extensions système", "Extensiones del sistema", "Systemerweiterungen", "システム拡張") }
    static var keep: String { tr("Keep", "Garder", "Mantener", "Behalten", "許可") }
    static var launchAtLogin: String { tr("Open at login", "Ouvrir à l'ouverture de session", "Abrir al iniciar sesión", "Beim Anmelden öffnen", "ログイン時に開く") }
    static var liveProtection: String { tr("Live protection", "Protection en direct", "Protección en directo", "Echtzeitschutz", "リアルタイム保護") }
    static var monitorToggle: String { tr("Alert me when something sets itself to start automatically", "M'alerter quand quelque chose s'installe pour démarrer tout seul", "Avisarme cuando algo se configure para iniciarse solo", "Warnen, wenn sich etwas zum Autostart einrichtet", "自動起動を設定するものがあれば通知") }
    static var navNetwork: String { tr("Network", "Réseau", "Red", "Netzwerk", "ネットワーク") }
    static var navOverview: String { tr("Overview", "Vue d'ensemble", "Resumen", "Übersicht", "概要") }
    static var navQuarantine: String { tr("Quarantine", "Quarantaine", "Cuarentena", "Quarantäne", "隔離") }
    static var scheduleHeader: String { tr("Scheduled scan", "Analyse programmée", "Análisis programado", "Geplanter Scan", "定期スキャン") }
    static var scheduleOff: String { tr("Off", "Désactivée", "Desactivado", "Aus", "オフ") }
    static var scheduleDaily: String { tr("Every day", "Tous les jours", "Cada día", "Täglich", "毎日") }
    static var scheduleWeekly: String { tr("Every Monday", "Tous les lundis", "Cada lunes", "Jeden Montag", "毎週月曜") }
    static var scheduleHour: String { tr("At", "À", "A las", "Um", "時刻") }
    static var scheduleFull: String { tr("Full scan (slower)", "Analyse complète (plus longue)", "Análisis completo (más lento)", "Vollständiger Scan (langsamer)", "フルスキャン（時間がかかります）") }
    static var scheduleNote: String { tr("Runs while Bastion is open; a scan missed while the Mac slept runs when it wakes. You're notified if something is found.", "Se lance quand Bastion est ouvert ; une analyse manquée pendant la veille se fait au réveil. Vous êtes prévenu si quelque chose est trouvé.", "Se ejecuta con Bastion abierto; uno perdido en reposo se hace al despertar. Te avisa si encuentra algo.", "Läuft, solange Bastion offen ist; ein verpasster Scan folgt nach dem Ruhezustand. Funde werden gemeldet.", "Bastion の起動中に実行し、スリープ中に逃した分は復帰時に行います。検出時に通知します。") }
    static var reportExport: String { tr("Report", "Rapport", "Informe", "Bericht", "レポート") }
    static var reportPDF: String { tr("Export as PDF…", "Exporter en PDF…", "Exportar como PDF…", "Als PDF exportieren …", "PDF で書き出す…") }
    static var reportJSON: String { tr("Export as JSON…", "Exporter en JSON…", "Exportar como JSON…", "Als JSON exportieren …", "JSON で書き出す…") }
    static var reportTitle: String { tr("Bastion security report", "Rapport de sécurité Bastion", "Informe de seguridad de Bastion", "Bastion-Sicherheitsbericht", "Bastion セキュリティレポート") }
    static func reportLastScan(_ d: String) -> String { tr("Last scan: \(d)", "Dernière analyse : \(d)", "Último análisis: \(d)", "Letzter Scan: \(d)", "前回のスキャン：\(d)") }
    static var reportNoScan: String { tr("No scan yet", "Pas encore d'analyse", "Aún sin análisis", "Noch kein Scan", "スキャン未実施") }
    static func reportFindings(_ n: Int) -> String { tr("Detections: \(n)", "Détections : \(n)", "Detecciones: \(n)", "Funde: \(n)", "検出：\(n)") }
    static var reportChecks: String { tr("Security check", "Vérification de sécurité", "Comprobación de seguridad", "Sicherheitsprüfung", "セキュリティチェック") }
    static var reportQuarantine: String { tr("Quarantine", "Quarantaine", "Cuarentena", "Quarantäne", "隔離") }
    static var reportFailed: String { tr("The report could not be saved", "Le rapport n'a pas pu être enregistré", "No se pudo guardar el informe", "Der Bericht konnte nicht gesichert werden", "レポートを保存できませんでした") }
    static var navScan: String { tr("Malware Scan", "Analyse antimalware", "Análisis de malware", "Malware-Scan", "マルウェアスキャン") }
    static var navSecurity: String { tr("Security Check", "Contrôle de sécurité", "Revisión de seguridad", "Sicherheitscheck", "セキュリティチェック") }
    static var navStartup: String { tr("Startup Items", "Démarrage", "Inicio", "Autostart", "自動起動") }
    static var networkHint: String { tr("Only your own processes are visible without the administrator password.", "Sans mot de passe administrateur, seuls tes propres processus sont visibles.", "Sin contraseña de administrador solo se ven tus procesos.", "Ohne Administratorpasswort sind nur deine Prozesse sichtbar.", "管理者パスワードなしでは自分のプロセスのみ表示されます。") }
    static var networkSubtitle: String { tr("Which apps are connected to the internet, and where to.", "Quelles apps sont connectées à internet, et vers où.", "Qué apps están conectadas a internet y adónde.", "Welche Apps mit dem Internet verbunden sind, und wohin.", "どのアプリがどこに接続しているか。") }
    static var networkToggle: String { tr("Alert me when an unsigned program connects to the internet", "M'alerter quand un programme non signé se connecte à internet", "Avisarme cuando un programa sin firmar se conecte", "Warnen, wenn ein unsigniertes Programm ins Internet geht", "署名のないプログラムが接続したら通知") }
    static var neverScanned: String { tr("No scan yet", "Aucune analyse pour l'instant", "Sin análisis todavía", "Noch kein Scan", "まだスキャンしていません") }
    static var noScanYet: String { tr("Start a scan to check your Mac.", "Lance une analyse pour vérifier ton Mac.", "Inicia un análisis para revisar tu Mac.", "Starte einen Scan, um deinen Mac zu prüfen.", "スキャンして Mac を確認しましょう。") }
    static var nothingFound: String { tr("No threats found.", "Aucune menace trouvée.", "No se encontraron amenazas.", "Keine Bedrohungen gefunden.", "脅威は見つかりませんでした。") }
    static var off: String { tr("Off", "Désactivée", "Desactivada", "Aus", "オフ") }
    static var on: String { tr("On", "Activée", "Activada", "An", "オン") }
    static var onlySuspicious: String { tr("Only suspicious", "Seulement les suspects", "Solo sospechosos", "Nur verdächtige", "疑わしいもののみ") }
    static var openBastion: String { tr("Open Bastion", "Ouvrir Bastion", "Abrir Bastion", "Bastion öffnen", "Bastion を開く") }
    static var quarantineAction: String { tr("Quarantine", "Mettre en quarantaine", "Poner en cuarentena", "Isolieren", "隔離") }
    static var quarantineEmpty: String { tr("Nothing in quarantine.", "Rien en quarantaine.", "Nada en cuarentena.", "Nichts in Quarantäne.", "隔離中の項目はありません。") }
    static var quarantineFailed: String { tr("Couldn't quarantine it", "Impossible de le mettre en quarantaine", "No se pudo poner en cuarentena", "Konnte nicht isoliert werden", "隔離できませんでした") }
    static var quarantineSubtitle: String { tr("Isolated items can't run. Restore one if it was a false alarm.", "Les éléments isolés ne peuvent plus s'exécuter. Restaure-en un si c'était une fausse alerte.", "Los elementos aislados no pueden ejecutarse. Restaura si fue una falsa alarma.", "Isolierte Objekte können nicht laufen. Bei Fehlalarm wiederherstellen.", "隔離した項目は実行できません。誤検知なら復元できます。") }
    static var quickScan: String { tr("Quick Scan", "Analyse rapide", "Análisis rápido", "Schnellscan", "クイックスキャン") }
    static var quit: String { tr("Quit Bastion", "Quitter Bastion", "Salir de Bastion", "Bastion beenden", "Bastion を終了") }
    static var recentAlerts: String { tr("Recent alerts", "Alertes récentes", "Alertas recientes", "Letzte Warnungen", "最近の警告") }
    static var refresh: String { tr("Refresh", "Actualiser", "Actualizar", "Aktualisieren", "更新") }
    static var remove: String { tr("Remove", "Retirer", "Quitar", "Entfernen", "削除") }
    static var restore: String { tr("Restore", "Restaurer", "Restaurar", "Wiederherstellen", "復元") }
    static var restoreFailed: String { tr("Couldn't restore it", "Impossible de le restaurer", "No se pudo restaurar", "Konnte nicht wiederhergestellt werden", "復元できませんでした") }
    static var revealInFinder: String { tr("Show in Finder", "Afficher dans le Finder", "Mostrar en el Finder", "Im Finder zeigen", "Finder で表示") }
    static var rulesHint: String { tr("Bastion uses Apple's XProtect rules, already on your Mac, plus a few of its own.", "Bastion utilise les règles XProtect d'Apple, déjà sur ton Mac, plus quelques règles à lui.", "Bastion usa las reglas XProtect de Apple y algunas propias.", "Bastion nutzt Apples XProtect-Regeln und ein paar eigene.", "Bastion は Mac 内の Apple XProtect ルールと独自ルールを使います。") }
    static var save: String { tr("Save", "Enregistrer", "Guardar", "Sichern", "保存") }
    static var scanFolder: String { tr("Scan a Folder…", "Analyser un dossier…", "Analizar una carpeta…", "Ordner scannen …", "フォルダをスキャン…") }
    static var scanSubtitle: String { tr("Looks for known malware in apps, downloads and startup programs.", "Cherche les malwares connus dans les apps, téléchargements et programmes de démarrage.", "Busca malware conocido en apps, descargas y programas de inicio.", "Sucht bekannte Schadsoftware in Apps, Downloads und Autostart.", "アプリ、ダウンロード、自動起動の既知のマルウェアを検索。") }
    static var securitySubtitle: String { tr("The protections built into macOS, and whether they're on.", "Les protections intégrées à macOS, et si elles sont actives.", "Las protecciones de macOS y si están activas.", "Die Schutzfunktionen von macOS und ob sie aktiv sind.", "macOS の保護機能と有効状態。") }
    static var showMenuBar: String { tr("Show Bastion in the menu bar", "Afficher Bastion dans la barre de menus", "Mostrar Bastion en la barra de menús", "Bastion in der Menüleiste zeigen", "メニューバーに表示") }
    static var sigAdHoc: String { tr("Ad-hoc signed (no known developer)", "Signé sans développeur identifié", "Firmado sin desarrollador identificado", "Ad-hoc signiert (kein bekannter Entwickler)", "アドホック署名（開発元不明）") }
    static var sigAppStore: String { tr("From the App Store", "De l'App Store", "Del App Store", "Aus dem App Store", "App Store から") }
    static var sigApple: String { tr("Signed by Apple", "Signé par Apple", "Firmado por Apple", "Von Apple signiert", "Apple が署名") }
    static var sigInvalid: String { tr("Invalid signature (modified after signing)", "Signature invalide (modifié après signature)", "Firma no válida (modificado)", "Ungültige Signatur (nachträglich verändert)", "無効な署名（署名後に変更）") }
    static var sigUnsigned: String { tr("Not signed", "Non signé", "Sin firmar", "Nicht signiert", "署名なし") }
    static var sourceCode: String { tr("Source code on GitHub (MIT)", "Code source sur GitHub (MIT)", "Código fuente en GitHub (MIT)", "Quellcode auf GitHub (MIT)", "GitHub のソースコード（MIT）") }
    static var startupSubtitle: String { tr("Everything set to start or load by itself: where malware hides.", "Tout ce qui démarre ou se charge tout seul : là où se cachent les malwares.", "Todo lo que se inicia solo: donde se esconde el malware.", "Alles, was von selbst startet: wo sich Schadsoftware versteckt.", "自動で起動・読み込まれるもの：マルウェアの潜む場所。") }
    static var statusSafe: String { tr("Your Mac is protected", "Ton Mac est protégé", "Tu Mac está protegido", "Dein Mac ist geschützt", "Mac は保護されています") }
    static var stop: String { tr("Stop", "Arrêter", "Detener", "Stopp", "停止") }
    static var unknownProgram: String { tr("Unknown program", "Programme inconnu", "Programa desconocido", "Unbekanntes Programm", "不明なプログラム") }
    static var version: String { tr("Version", "Version", "Versión", "Version", "バージョン") }
    static var vtCheck: String { tr("VirusTotal", "VirusTotal", "VirusTotal", "VirusTotal", "VirusTotal") }
    static var vtChecking: String { tr("checking…", "vérification…", "comprobando…", "wird geprüft …", "確認中…") }
    static var vtExplain: String { tr("Only the file's SHA-256 fingerprint is sent, never the file. The free key allows 4 lookups a minute.", "Seule l'empreinte SHA-256 du fichier est envoyée, jamais le fichier. La clé gratuite permet 4 vérifications par minute.", "Solo se envía la huella SHA-256, nunca el archivo. La clave gratuita permite 4 consultas por minuto.", "Nur der SHA-256-Fingerabdruck wird gesendet, nie die Datei. Der kostenlose Schlüssel erlaubt 4 Abfragen pro Minute.", "送信するのは SHA-256 のみで、ファイルは送りません。無料キーは毎分4回まで。") }
    static var vtGetKey: String { tr("Get a free key", "Obtenir une clé gratuite", "Obtener una clave gratuita", "Kostenlosen Schlüssel holen", "無料キーを取得") }
    static var vtKey: String { tr("API key", "Clé API", "Clave API", "API-Schlüssel", "API キー") }
    static var vtNoKey: String { tr("Add your VirusTotal key in Settings.", "Ajoute ta clé VirusTotal dans les réglages.", "Añade tu clave de VirusTotal en Ajustes.", "Füge deinen VirusTotal-Schlüssel in den Einstellungen hinzu.", "設定で VirusTotal キーを追加してください。") }
    static var vtNotFound: String { tr("unknown to VirusTotal", "inconnu de VirusTotal", "desconocido para VirusTotal", "VirusTotal unbekannt", "VirusTotal に未登録") }
    static var vtRateLimited: String { tr("too many lookups, try again in a minute", "trop de vérifications, réessaie dans une minute", "demasiadas consultas, espera un minuto", "zu viele Abfragen, gleich nochmal", "回数制限です。1分後に再試行") }

    static func cXProtectVersion(_ v: String) -> String { tr("Apple's malware rules, version \(v).", "Règles antimalware d'Apple, version \(v).", "Reglas antimalware de Apple, versión \(v).", "Apples Malware-Regeln, Version \(v).", "Apple のマルウェアルール、バージョン \(v)。") }
    static func connectionsCount(_ n: Int) -> String { tr("\(n) connection(s)", "\(n) connexion(s)", "\(n) conexión(es)", "\(n) Verbindung(en)", "接続 \(n)") }
    static func filesChecked(_ n: Int) -> String { tr("\(n) files checked", "\(n) fichiers vérifiés", "\(n) archivos revisados", "\(n) Dateien geprüft", "\(n) 個のファイルを確認") }
    static func lastScan(_ d: String) -> String { tr("Last scan: \(d)", "Dernière analyse : \(d)", "Último análisis: \(d)", "Letzter Scan: \(d)", "前回のスキャン：\(d)") }
    static func newLaunchItem(_ n: String) -> String { tr("“\(n)” set itself to start automatically", "« \(n) » s'est installé pour démarrer tout seul", "«\(n)» se configuró para iniciarse solo", "„\(n)“ hat sich für den Autostart eingerichtet", "「\(n)」が自動起動を設定しました") }
    static func rulesInfo(_ rules: Int, _ skipped: Int, _ version: String) -> String { tr("\(rules) rules in use (XProtect \(version)), \(skipped) not supported yet.", "\(rules) règles utilisées (XProtect \(version)), \(skipped) pas encore prises en charge.", "\(rules) reglas en uso (XProtect \(version)), \(skipped) aún no compatibles.", "\(rules) Regeln aktiv (XProtect \(version)), \(skipped) noch nicht unterstützt.", "使用中のルール \(rules)（XProtect \(version)）、未対応 \(skipped)。") }
    static func sigDeveloper(_ who: String) -> String { tr("Signed by \(who)", "Signé par \(who)", "Firmado por \(who)", "Signiert von \(who)", "\(who) が署名") }
    static func threatsFound(_ n: Int) -> String { tr("\(n) threat(s) found", "\(n) menace(s) trouvée(s)", "\(n) amenaza(s) encontrada(s)", "\(n) Bedrohung(en) gefunden", "脅威 \(n) 件") }
    static func toReview(_ n: Int) -> String { tr("\(n) to review", "\(n) à revoir", "\(n) por revisar", "\(n) zu prüfen", "要確認 \(n)") }
    static func unsignedConnects(_ p: String) -> String { tr("Unsigned program “\(p)” connected to the internet", "Le programme non signé « \(p) » s'est connecté à internet", "El programa sin firmar «\(p)» se conectó", "Unsigniertes Programm „\(p)“ ist online gegangen", "署名のない「\(p)」が接続しました") }
    static func vtResult(_ bad: Int, _ total: Int) -> String { tr("\(bad)/\(total) engines flag it", "\(bad)/\(total) moteurs le signalent", "\(bad)/\(total) motores lo marcan", "\(bad)/\(total) Engines melden es", "\(total) 中 \(bad) のエンジンが検出") }
}
