#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.h"
#include "sqlite3.h"
#include "functions.h"
#include <iostream>
#include <string>
#include <clocale>
#include <sstream>
#include <vector>
#include <map>
#include <chrono>
#include <random>
#include <fstream>


// === ЧТЕНИЕ ПЕРЕМЕННОЙ ИЗ .ENV ===
std::string getEnvValue(const std::string& key, const std::string& defaultValue) {
    std::ifstream file(".env");
    if (!file.is_open()) {
        std::cerr << "[WARN] Файл .env не найден, используем значение по умолчанию" << std::endl;
        return defaultValue;
    }

    std::string line;
    while (std::getline(file, line)) {
        if (line.empty() || line[0] == '#') continue;
        size_t pos = line.find('=');
        if (pos != std::string::npos) {
            std::string k = line.substr(0, pos);
            std::string v = line.substr(pos + 1);
            if (k == key) return v;
        }
    }
    return defaultValue;
}

// === ФУНКЦИЯ ДЛЯ ВЫПОЛНЕНИЯ SQL ЗАПРОСОВ ===
bool executeSQL(sqlite3* db, const std::string& sql) {
    char* errMsg = nullptr;
    int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        std::cerr << "Ошибка SQL: " << errMsg << std::endl;
        sqlite3_free(errMsg);
        return false;
    }
    return true;
}

void cleanupBlacklist(sqlite3* db) {
    const char* sql =
        "DELETE FROM token_blacklist WHERE expires_at <= ?;";

    sqlite3_stmt* stmt = nullptr;

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        std::cerr << "Ошибка подготовки очистки Blacklist: "
            << sqlite3_errmsg(db) << std::endl;
        return;
    }

    const auto now = std::chrono::system_clock::to_time_t(
        std::chrono::system_clock::now()
    );

    sqlite3_bind_int64(stmt, 1, static_cast<sqlite3_int64>(now));

    if (sqlite3_step(stmt) != SQLITE_DONE) {
        std::cerr << "Ошибка очистки Blacklist: "
            << sqlite3_errmsg(db) << std::endl;
    }

    sqlite3_finalize(stmt);
}



int main() {
    
    setlocale(LC_ALL, "Russian");

    // === СЕКРЕТНЫЙ КЛЮЧ ДЛЯ JWT ===
    const std::string JWT_SECRET = getEnvValue("JWT_SECRET", "default_fallback_key_if_env_missing");

    std::cout << "========================================" << std::endl;
    std::cout << "Запуск сервера аутентификации..." << std::endl;
    std::cout << "Используется хеширование Argon2id" << std::endl;

    // === ПОДКЛЮЧЕНИЕ К БАЗЕ ДАННЫХ ===
    sqlite3* db;
    int rc = sqlite3_open("database.db", &db);

    if (rc != SQLITE_OK) {
        std::cerr << "Ошибка: Не удалось открыть базу данных: " << sqlite3_errmsg(db) << std::endl;
        return 1;
    }

    std::cout << "База данных подключена" << std::endl;

    // === СОЗДАНИЕ ТАБЛИЦЫ ПОЛЬЗОВАТЕЛЕЙ ===
    std::string createTableSQL =
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "login TEXT UNIQUE NOT NULL,"
        "hash TEXT NOT NULL,"
        "salt TEXT NOT NULL,"
        "created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
        ");";

    if (!executeSQL(db, createTableSQL)) {
        std::cerr << "Ошибка: Не удалось создать таблицу" << std::endl;
        sqlite3_close(db);
        return 1;
    }

    // === СОЗДАНИЕ ТАБЛИЦЫ BLACKLIST ===
    std::string createBlacklistSQL =
        "CREATE TABLE IF NOT EXISTS token_blacklist ("
        "token_hash TEXT PRIMARY KEY,"
        "expires_at INTEGER NOT NULL"
        ");";

    if (!executeSQL(db, createBlacklistSQL)) {
        std::cerr << "Ошибка: Не удалось создать таблицу token_blacklist" << std::endl;
        sqlite3_close(db);
        return 1;
    }

    // === СОЗДАНИЕ ТАБЛИЦЫ REFRESH TOKENS ===
    std::string createRefreshSQL =
        "CREATE TABLE IF NOT EXISTS refresh_tokens ("
        "token_hash TEXT PRIMARY KEY,"
        "user_login TEXT NOT NULL,"
        "expires_at INTEGER NOT NULL"
        ");";

    if (!executeSQL(db, createRefreshSQL)) {
        std::cerr << "Ошибка: Не удалось создать таблицу refresh_tokens" << std::endl;
        sqlite3_close(db);
        return 1;
    }

    std::cout << "Таблица users готова" << std::endl;
    std::cout << "========================================" << std::endl;

    // === ХРАНИЛИЩЕ ПОПЫТОК ВХОДА ===
    // Структура: логин → { количество неудач, время разблокировки }
    std::map<std::string, LoginAttempt> loginAttempts;

    // Настройки rate limiting
    const int MAX_FAILS = 5;                    // максимум неудачных попыток
    const int LOCK_DURATION_SEC = 300;          // блокировка на 5 минут (300 секунд)

    // === RATE LIMIT ПО IP ===
    std::map<std::string, LoginAttempt> ipAttempts;
    const int MAX_IP_FAILS = 20;              // 20 неудач с одного IP
    const int IP_LOCK_DURATION_SEC = 300;     // блокировка на 5 минут

    // === ANTI-REPLAY (NONCE) ===
    // Хранит использованные nonce: nonce → время использования
    std::map<std::string, std::chrono::steady_clock::time_point> usedNonces;
    const int NONCE_TTL_SEC = 10;  // nonce живёт 10 секунд

   

    httplib::SSLServer svr("certs/server.crt", "certs/server.key");

    // === CORS ДЛЯ ВСЕХ ЗАПРОСОВ (включая 404) ===
    svr.set_pre_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        std::string origin = "null";
        if (req.has_header("Origin")) {
            origin = req.get_header_value("Origin");
        }

        res.set_header("Access-Control-Allow-Origin", origin);
        res.set_header("Access-Control-Allow-Credentials", "true"); // <--- Важно!
        res.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        res.set_header("Access-Control-Allow-Headers", "Content-Type, Authorization");

        // Если это preflight-запрос OPTIONS — сразу отвечаем 200 OK
        if (req.method == "OPTIONS") {
            res.status = 200;
            return httplib::Server::HandlerResponse::Handled;
        }

        return httplib::Server::HandlerResponse::Unhandled;
    });

    // === ОБРАБОТЧИК GET /salt ===
    // Возвращает соль пользователя или случайную соль,
    // если пользователь не найден (чтобы не раскрывать существование)
    svr.Get("/salt", [&db](const httplib::Request& req, httplib::Response& res) {
        res.set_header("Content-Type", "text/plain; charset=utf-8");

        // Получаем логин из query-параметра
        std::string login;
        if (req.has_param("login")) {
            login = req.get_param_value("login");
        }

        if (login.empty()) {
            res.status = 400;
            res.set_content("ERROR: login required", "text/plain; charset=utf-8");
            return;
        }

        // === RATE LIMIT НА /salt ===
        // 10 запросов в минуту на логин
        static std::map<std::string, std::pair<int, std::chrono::steady_clock::time_point>> saltLimits;
        const int SALT_MAX_REQUESTS = 10;
        const int SALT_WINDOW_SEC = 60;

        auto now = std::chrono::steady_clock::now();
        auto& entry = saltLimits[login];

        if (std::chrono::duration_cast<std::chrono::seconds>(now - entry.second).count() >= SALT_WINDOW_SEC) {
            entry.first = 0;
            entry.second = now;
        }

        entry.first++;

        if (entry.first > SALT_MAX_REQUESTS) {
            res.status = 429;
            res.set_content("ERROR: too many requests", "text/plain; charset=utf-8");
            return;
        }

        // Ищем соль в БД
        std::string sql = "SELECT salt FROM users WHERE login = '" + login + "';";
        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);

        if (rc == SQLITE_OK) {
            rc = sqlite3_step(stmt);
            if (rc == SQLITE_ROW) {
                // Пользователь найден — возвращаем его соль
                std::string salt = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
                res.set_content(salt, "text/plain; charset=utf-8");
                sqlite3_finalize(stmt);
                return;
            }
            sqlite3_finalize(stmt);
        }

        // Пользователь не найден — возвращаем детерминированную фиктивную соль
        // (чтобы злоумышленник не мог определить, существует ли пользователь,
        //  по формату соли — у нас всегда hex из 32 символов)
        std::string fakeSaltValue = fakeSalt(login);
        res.set_content(fakeSaltValue, "text/plain; charset=utf-8");
    });

    // === ОБРАБОТЧИК /register ===
    svr.Post("/register", [&db, &usedNonces, NONCE_TTL_SEC](const httplib::Request& req, httplib::Response& res) {
        res.set_header("Content-Type", "text/plain; charset=utf-8");

        // Парсим JSON
        std::string login = parseJSON(req.body, "login");
        std::string hash = parseJSON(req.body, "hash");
        std::string salt = parseJSON(req.body, "salt");
        std::string timestamp = parseJSONNumber(req.body, "timestamp");

        // === ПРОВЕРКА TIMESTAMP ===
        if (!isTimestampValid(timestamp, 3000)) {
            res.status = 400;
            res.set_content("ERROR: \xd0\x97\xd0\xb0\xd0\xbf\xd1\x80\xd0\xbe\xd1\x81 \xd1\x83\xd1\x81\xd1\x82\xd0\xb0\xd1\x80\xd0\xb5\xd0\xbb. \xd0\x9e\xd0\xb1\xd0\xbd\xd0\xbe\xd0\xb2\xd0\xb8\xd1\x82\xd0\xb5 \xd1\x81\xd1\x82\xd1\x80\xd0\xb0\xd0\xbd\xd0\xb8\xd1\x86\xd1\x83", "text/plain; charset=utf-8");
            return;
        }

        if (login.empty() || hash.empty() || salt.empty()) {
            res.status = 400;
            res.set_content("ERROR: \xd0\x9d\xd0\xb5\xd0\xb2\xd0\xb5\xd1\x80\xd0\xbd\xd1\x8b\xd0\xb5 \xd0\xb4\xd0\xb0\xd0\xbd\xd0\xbd\xd1\x8b\xd0\xb5", "text/plain; charset=utf-8");
            return;
        }

        // === RATE LIMIT НА /register ===
        // 5 запросов в минуту на логин
        static std::map<std::string, std::pair<int, std::chrono::steady_clock::time_point>> registerLimits;
        const int REG_MAX_REQUESTS = 5;
        const int REG_WINDOW_SEC = 60;

        auto now = std::chrono::steady_clock::now();
        auto& entry = registerLimits[login];

        if (std::chrono::duration_cast<std::chrono::seconds>(now - entry.second).count() >= REG_WINDOW_SEC) {
            entry.first = 0;
            entry.second = now;
        }

        entry.first++;

        if (entry.first > REG_MAX_REQUESTS) {
            res.status = 429;
            res.set_content("ERROR: too many requests", "text/plain; charset=utf-8");
            return;
        }

        // Проверяем, существует ли пользователь
        std::string checkSQL = "SELECT id FROM users WHERE login = '" + login + "';";
        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db, checkSQL.c_str(), -1, &stmt, nullptr);

        if (rc != SQLITE_OK) {
            res.set_content("OK: \xd0\x9e\xd1\x88\xd0\xb8\xd0\xb1\xd0\xba\xd0\xb0 \xd0\xb1\xd0\xb0\xd0\xb7\xd1\x8b \xd0\xb4\xd0\xb0\xd0\xbd\xd0\xbd\xd1\x8b\xd1\x85", "text/plain; charset=utf-8");
            return;
        }

        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            sqlite3_finalize(stmt);
            res.set_content("OK: \xd0\x9f\xd0\xbe\xd0\xbb\xd1\x8c\xd0\xb7\xd0\xbe\xd0\xb2\xd0\xb0\xd1\x82\xd0\xb5\xd0\xbb\xd1\x8c \xd1\x83\xd0\xb6\xd0\xb5 \xd1\x81\xd1\x83\xd1\x89\xd0\xb5\xd1\x81\xd1\x82\xd0\xb2\xd1\x83\xd0\xb5\xd1\x82", "text/plain; charset=utf-8");
            return;
        }
        sqlite3_finalize(stmt);

        // Сохраняем hash и salt
        std::string insertSQL =
            "INSERT INTO users (login, hash, salt) VALUES ('" + login + "', '" + hash + "', '" + salt + "');";

        if (executeSQL(db, insertSQL)) {
            res.set_content("OK: \xd0\xa0\xd0\xb5\xd0\xb3\xd0\xb8\xd1\x81\xd1\x82\xd1\x80\xd0\xb0\xd1\x86\xd0\xb8\xd1\x8f \xd1\x83\xd1\x81\xd0\xbf\xd0\xb5\xd1\x88\xd0\xbd\xd0\xb0", "text/plain; charset=utf-8");
            
        }
        else {
            res.set_content("OK: \xd0\x9e\xd1\x88\xd0\xb8\xd0\xb1\xd0\xba\xd0\xb0 \xd1\x80\xd0\xb5\xd0\xb3\xd0\xb8\xd1\x81\xd1\x82\xd1\x80\xd0\xb0\xd1\x86\xd0\xb8\xd0\xb8", "text/plain; charset=utf-8");
            
        }
    });

    // === ОБРАБОТЧИК /login ===
    svr.Post("/login", [&db, &loginAttempts, &ipAttempts, &usedNonces, MAX_FAILS, LOCK_DURATION_SEC, MAX_IP_FAILS, IP_LOCK_DURATION_SEC, NONCE_TTL_SEC, JWT_SECRET](const httplib::Request& req, httplib::Response& res) {
        res.set_header("Content-Type", "application/json; charset=utf-8");

        // Парсим JSON
        std::string login = parseJSON(req.body, "login");
        std::string hash = parseJSON(req.body, "hash");
        std::string timestamp = parseJSONNumber(req.body, "timestamp");

        // === ПРОВЕРКА БЛОКИРОВКИ ПО IP ===
        std::string clientIp = req.remote_addr;
        if (isLocked(clientIp, ipAttempts)) {
            res.status = 429;
            res.set_content(R"({"success":false,"message":"\u0421\u043b\u0438\u0448\u043a\u043e\u043c \u043c\u043d\u043e\u0433\u043e \u043f\u043e\u043f\u044b\u0442\u043e\u043a \u0441 \u044d\u0442\u043e\u0433\u043e IP. \u041f\u043e\u043f\u0440\u043e\u0431\u0443\u0439\u0442\u0435 \u043f\u043e\u0437\u0436\u0435."})", "application/json; charset=utf-8"); 
            return;
        }

        // === ПРОВЕРКА TIMESTAMP ===
        if (!isTimestampValid(timestamp, 3000)) {
            res.status = 400;
            res.set_content(R"({"success":false,"message":"\u0417\u0430\u043f\u0440\u043e\u0441 \u0443\u0441\u0442\u0430\u0440\u0435\u043b. \u041e\u0431\u043d\u043e\u0432\u0438\u0442\u0435 \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0443"})", "application/json; charset=utf-8");
            return;
        }

        if (login.empty() || hash.empty()) {
            res.status = 400;
            res.set_content(R"({"success":false,"message":"\u041d\u0435\u0432\u0435\u0440\u043d\u044b\u0439 \u043b\u043e\u0433\u0438\u043d \u0438\u043b\u0438 \u043f\u0430\u0440\u043e\u043b\u044c"})", "application/json; charset=utf-8"); 
            return;
        }

        // === ПРОВЕРКА БЛОКИРОВКИ ===
        if (isLocked(login, loginAttempts)) {
            res.status = 429;
            res.set_content(R"({"success":false,"message":"\u0421\u043b\u0438\u0448\u043a\u043e\u043c \u043c\u043d\u043e\u0433\u043e \u043f\u043e\u043f\u044b\u0442\u043e\u043a. \u041f\u043e\u043f\u0440\u043e\u0431\u0443\u0439\u0442\u0435 \u043f\u043e\u0437\u0436\u0435"})", "application/json; charset=utf-8");
            return;
        }

        // Ищем пользователя в БД
        std::string sql = "SELECT hash FROM users WHERE login = '" + login + "';";
        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);

        bool authSuccess = false;

        if (rc == SQLITE_OK) {
            rc = sqlite3_step(stmt);
            if (rc == SQLITE_ROW) {
                std::string dbHash = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
                if (dbHash == hash) {
                    authSuccess = true;
                }
            }
            sqlite3_finalize(stmt);
        }

        // Единый ответ для всех ошибок + rate limiting
        if (authSuccess) {
            resetFails(login, loginAttempts);
            resetFails(clientIp, ipAttempts);

            // 1. Генерируем Access Token (JWT на 15 минут)
            std::string accessToken = generateJWT(login, JWT_SECRET);

            // 2. Генерируем Refresh Token (случайная строка на 7 дней)
            std::string refreshToken = generateRefreshToken();
            long long refreshExpiresAt = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count() + 7 * 24 * 3600; // +7 дней

            // 3. Сохраняем хеш Refresh Token в БД
            std::string refreshHash = hashToken(refreshToken);
            std::string insertRefreshSQL = "INSERT OR REPLACE INTO refresh_tokens (token_hash, user_login, expires_at) VALUES ('" + refreshHash + "', '" + login + "', " + std::to_string(refreshExpiresAt) + ");";
            executeSQL(db, insertRefreshSQL);

            // 4. Отправляем оба токена в куках (в виде отдельных заголовков)
            std::string accessCookie = "access_token=" + accessToken + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=900";
            std::string refreshCookie = "refresh_token=" + refreshToken + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800";

            // Добавляем в список заголовков (не перезаписываем)
            res.headers.emplace("Set-Cookie", accessCookie);
            res.headers.emplace("Set-Cookie", refreshCookie);

            res.set_content(R"({"success":true,"login":")" + login + R"("})", "application/json; charset=utf-8");
        }
        else {
            // Учитываем неудачную попытку по логину и IP
            recordFail(login, loginAttempts, MAX_FAILS, LOCK_DURATION_SEC);
            recordFail(clientIp, ipAttempts, MAX_IP_FAILS, IP_LOCK_DURATION_SEC);
            res.status = 401;
            res.set_content(R"({"success":false,"message":"\u041d\u0435\u0432\u0435\u0440\u043d\u044b\u0439 \u043b\u043e\u0433\u0438\u043d \u0438\u043b\u0438 \u043f\u0430\u0440\u043e\u043b\u044c"})", "application/json; charset=utf-8");
        }
    });


    // === ЭНДПОИНТ /refresh С РОТАЦИЕЙ ТОКЕНОВ ===
    svr.Post("/refresh", [&db, JWT_SECRET](const httplib::Request& req, httplib::Response& res) {
        res.set_header("Content-Type", "text/plain; charset=utf-8");

        // 1. Извлекаем Refresh Token из Cookie
        std::string refreshToken;

        if (req.has_header("Cookie")) {
            std::string cookies = req.get_header_value("Cookie");
            size_t pos = cookies.find("refresh_token=");

            if (pos != std::string::npos) {
                pos += std::string("refresh_token=").length();

                size_t end = cookies.find(";", pos);
                if (end == std::string::npos) {
                    end = cookies.length();
                }

                refreshToken = cookies.substr(pos, end - pos);
            }
        }

        if (refreshToken.empty()) {
            res.status = 401;
            res.set_content("ERROR: Refresh Token отсутствует", "text/plain; charset=utf-8");
            return;
        }

        // 2. Хешируем полученный токен
        std::string oldHash = hashToken(refreshToken);

        // 3. Начинаем транзакцию SQLite
        if (!executeSQL(db, "BEGIN IMMEDIATE;")) {
            res.status = 500;
            res.set_content("ERROR: Ошибка базы данных", "text/plain; charset=utf-8");
            return;
        }

        // 4. Ищем Refresh Token в базе
        sqlite3_stmt* stmt = nullptr;

        const char* selectSQL =
            "SELECT user_login, expires_at FROM refresh_tokens WHERE token_hash = ?;";

        int rc = sqlite3_prepare_v2(db, selectSQL, -1, &stmt, nullptr);

        if (rc != SQLITE_OK) {
            executeSQL(db, "ROLLBACK;");
            res.status = 500;
            res.set_content("ERROR: Ошибка SQL", "text/plain; charset=utf-8");
            return;
        }

        sqlite3_bind_text(stmt, 1, oldHash.c_str(), -1, SQLITE_TRANSIENT);

        rc = sqlite3_step(stmt);

        if (rc != SQLITE_ROW) {
            sqlite3_finalize(stmt);
            executeSQL(db, "ROLLBACK;");

            res.status = 401;
            res.set_content("ERROR: Refresh Token недействителен", "text/plain; charset=utf-8");
            return;
        }

        std::string login =
            reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));

        long long expiresAt = sqlite3_column_int64(stmt, 1);

        sqlite3_finalize(stmt);

        // 5. Проверяем срок действия Refresh Token
        long long now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();

        if (now >= expiresAt) {
            // Удаляем просроченный токен
            sqlite3_stmt* deleteStmt = nullptr;

            sqlite3_prepare_v2(
                db,
                "DELETE FROM refresh_tokens WHERE token_hash = ?;",
                -1,
                &deleteStmt,
                nullptr
            );

            sqlite3_bind_text(deleteStmt, 1, oldHash.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(deleteStmt);
            sqlite3_finalize(deleteStmt);

            executeSQL(db, "COMMIT;");

            res.status = 401;
            res.set_content("ERROR: Refresh Token истёк", "text/plain; charset=utf-8");
            return;
        }

        // 6. Генерируем НОВЫЕ токены
        std::string newAccessToken = generateJWT(login, JWT_SECRET);
        std::string newRefreshToken = generateRefreshToken();

        // 7. Вычисляем хеш нового Refresh Token
        std::string newHash = hashToken(newRefreshToken);

        long long newExpiresAt = now + 7 * 24 * 3600;

        // 8. Удаляем старый Refresh Token из БД
        sqlite3_stmt* deleteStmt = nullptr;

        rc = sqlite3_prepare_v2(
            db,
            "DELETE FROM refresh_tokens WHERE token_hash = ?;",
            -1,
            &deleteStmt,
            nullptr
        );

        if (rc != SQLITE_OK) {
            executeSQL(db, "ROLLBACK;");
            res.status = 500;
            res.set_content("ERROR: Не удалось удалить старый токен", "text/plain; charset=utf-8");
            return;
        }

        sqlite3_bind_text(deleteStmt, 1, oldHash.c_str(), -1, SQLITE_TRANSIENT);

        rc = sqlite3_step(deleteStmt);
        sqlite3_finalize(deleteStmt);

        if (rc != SQLITE_DONE) {
            executeSQL(db, "ROLLBACK;");
            res.status = 500;
            res.set_content("ERROR: Ошибка удаления токена", "text/plain; charset=utf-8");
            return;
        }

        // 9. Сохраняем новый Refresh Token в БД
        sqlite3_stmt* insertStmt = nullptr;

        rc = sqlite3_prepare_v2(
            db,
            "INSERT INTO refresh_tokens (token_hash, user_login, expires_at) VALUES (?, ?, ?);",
            -1,
            &insertStmt,
            nullptr
        );

        if (rc != SQLITE_OK) {
            executeSQL(db, "ROLLBACK;");
            res.status = 500;
            res.set_content("ERROR: Не удалось сохранить новый токен", "text/plain; charset=utf-8");
            return;
        }

        sqlite3_bind_text(insertStmt, 1, newHash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(insertStmt, 2, login.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(insertStmt, 3, newExpiresAt);

        rc = sqlite3_step(insertStmt);
        sqlite3_finalize(insertStmt);

        if (rc != SQLITE_DONE) {
            executeSQL(db, "ROLLBACK;");
            res.status = 500;
            res.set_content("ERROR: Ошибка сохранения нового токена", "text/plain; charset=utf-8");
            return;
        }

        // 10. Подтверждаем транзакцию
        if (!executeSQL(db, "COMMIT;")) {
            executeSQL(db, "ROLLBACK;");
            res.status = 500;
            res.set_content("ERROR: Не удалось завершить транзакцию", "text/plain; charset=utf-8");
            return;
        }

        // 11. Устанавливаем обе новые Cookie
        std::string accessCookie =
            "access_token=" + newAccessToken +
            "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=900";

        std::string refreshCookie =
            "refresh_token=" + newRefreshToken +
            "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800";

        res.headers.emplace("Set-Cookie", accessCookie);
        res.headers.emplace("Set-Cookie", refreshCookie);

        res.set_content(
            "OK: Access Token и Refresh Token updated",
            "text/plain; charset=utf-8"
        );
        });


    // === ЗАЩИЩЁННЫЙ ЭНДПОИНТ /profile ===
    // Проверяет JWT из Cookie
    svr.Get("/profile", [&db, JWT_SECRET](const httplib::Request& req, httplib::Response& res) {
        res.set_header("Content-Type", "text/plain; charset=utf-8");

        cleanupBlacklist(db);

        // 1. Извлекаем JWT из Cookie
        std::string token = "";

        if (req.has_header("Cookie")) {
            std::string cookies = req.get_header_value("Cookie");
            size_t pos = cookies.find("access_token=");

            if (pos != std::string::npos) {
                pos += std::string("access_token=").length();

                size_t end = cookies.find(";", pos);

                if (end == std::string::npos) {
                    end = cookies.length();
                }

                token = cookies.substr(pos, end - pos);
            }
        }


        // 2. Проверяем JWT (подпись и срок действия)
        std::string login;
        if (!validateJWT(token, JWT_SECRET, login)) {
            res.status = 401;
            res.set_content("OK: \xd0\xa1\xd0\xb5\xd1\x81\xd1\x81\xd0\xb8\xd1\x8f \xd0\xbd\xd0\xb5\xd0\xb2\xd0\xb0\xd0\xbb\xd0\xb8\xd0\xb4\xd0\xbd\xd0\xb0", "text/plain; charset=utf-8");
            return;
        }

        // 3. Проверяем, не в Blacklist ли токен
        std::string tokenHash = hashToken(token);
        std::string sql = "SELECT 1 FROM token_blacklist WHERE token_hash = '" + tokenHash + "' AND expires_at > strftime('%s','now');";

        sqlite3_stmt* stmt;
        int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
        if (rc == SQLITE_OK) {
            rc = sqlite3_step(stmt);
            if (rc == SQLITE_ROW) {
                // Токен в черном списке
                sqlite3_finalize(stmt);
                res.status = 401;
                res.set_content("OK: \xd0\xa1\xd0\xb5\xd1\x81\xd1\x81\xd0\xb8\xd1\x8f \xd0\xbd\xd0\xb5\xd0\xb2\xd0\xb0\xd0\xbb\xd0\xb8\xd0\xb4\xd0\xbd\xd0\xb0", "text/plain; charset=utf-8");
                return;
            }
            sqlite3_finalize(stmt);
        }

        // 4. Всё ок — отдаём профиль
        res.set_content(R"({"success":true,"login":")" + login + R"("})", "application/json; charset=utf-8");
    });

    // === ЭНДПОИНТ /logout ===
    svr.Post("/logout", [&db, JWT_SECRET](const httplib::Request& req, httplib::Response& res) {
        res.set_header("Content-Type", "text/plain; charset=utf-8");

        // 1. Извлекаем токен из Cookie
        std::string token = "";
        if (req.has_header("Cookie")) {
            std::string cookies = req.get_header_value("Cookie");
            size_t pos = cookies.find("access_token=");
            if (pos != std::string::npos) {
                pos += std::string("access_token=").length();
                size_t end = cookies.find(";", pos);
                if (end == std::string::npos) end = cookies.length();
                token = cookies.substr(pos, end - pos);
            }
        }

        // Извлекаем Refresh Token из Cookie
        std::string refreshToken = "";
        if (req.has_header("Cookie")) {
            std::string cookies = req.get_header_value("Cookie");
            size_t pos = cookies.find("refresh_token=");
            if (pos != std::string::npos) {
                pos += std::string("refresh_token=").length();
                size_t end = cookies.find(";", pos);
                if (end == std::string::npos) end = cookies.length();
                refreshToken = cookies.substr(pos, end - pos);
            }
        }

        // Удаляем Refresh Token из базы данных
        if (!refreshToken.empty()) {
            std::string refreshHash = hashToken(refreshToken);
            std::string deleteSQL =
                "DELETE FROM refresh_tokens WHERE token_hash = '" + refreshHash + "';";
            executeSQL(db, deleteSQL);
        }

        if (!token.empty()) {
            // 2. Добавляем в Blacklist (храним хеш токена)
            std::string tokenHash = hashToken(token);

            // Получаем exp токена (чтобы знать, когда удалить из Blacklist)
            long long expTime = 0;
            try {
                auto decoded = jwt::decode(token);
                expTime = decoded.get_payload_claim("exp").as_integer();
            }
            catch (...) {
                expTime = 0;
            }

            if (expTime > 0) {
                std::string insertSQL = "INSERT OR REPLACE INTO token_blacklist (token_hash, expires_at) VALUES ('" + tokenHash + "', " + std::to_string(expTime) + ");";
                executeSQL(db, insertSQL);
            }
        }

        // 3. Очищаем Cookie у клиента
        res.headers.emplace("Set-Cookie",
            "access_token=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");

        res.headers.emplace("Set-Cookie",
            "refresh_token=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
    });

    std::cout << "Сервер запущен на https://localhost:8080" << std::endl;
    std::cout << "Для регистрации: POST /register" << std::endl;
    std::cout << "Для входа: POST /login" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "Нажмите Ctrl+C для остановки" << std::endl;

    // Раздаём файлы сайта по HTTP (чтобы работали Cookie)
    svr.set_mount_point("/", "./Website");

    if (!svr.listen("0.0.0.0", 8080)) {
        std::cerr << "Ошибка: не удалось запустить сервер на порту 8080" << std::endl;
        std::cin.get();
        sqlite3_close(db);
        return 1;
    }

    // Закрываем соединение с БД при завершении
    sqlite3_close(db);
    return 0;
}
