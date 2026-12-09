
# === ЭТАП 1: СБОРКА СЕРВЕРА ===
FROM ubuntu:24.04 AS builder

RUN apt-get update && apt-get install -y \
    g++ \
    make \
    cmake \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Копируем исходники сервера
COPY Server/ ./Server/


# Собираем SQLite как C
RUN gcc -O2 -c Server/sqlite3.c -o /app/sqlite3.o

# Собираем C++ сервер
RUN g++ -std=c++17 -O2 -pthread \
    -IServer \
    -IServer/packages/jwt-cpp.0.7.0/lib/native/include \
    -IServer/packages/PicoJSON.1.3.0/lib/native/include \
    -c Server/Server.cpp -o /app/Server.o

# Собираем дополнительные функции
RUN g++ -std=c++17 -O2 -pthread \
    -IServer \
    -IServer/packages/jwt-cpp.0.7.0/lib/native/include \
    -IServer/packages/PicoJSON.1.3.0/lib/native/include \
    -c Server/functions.cpp -o /app/functions.o

# Связываем все объектные файлы
RUN g++ -pthread \
    /app/Server.o \
    /app/functions.o \
    /app/sqlite3.o \
    -lssl -lcrypto \
    -o /app/auth_server




# === ЭТАП 2: ЗАПУСК СЕРВЕРА ===
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Копируем собранный сервер
COPY --from=builder /app/auth_server ./auth_server

# Копируем сайт
COPY Website/ ./Website/

# Порт HTTPS-сервера
EXPOSE 8080

CMD ["./auth_server"]
