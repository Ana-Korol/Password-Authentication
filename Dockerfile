# === ЭТАП 1: СБОРКА C++ СЕРВЕРА ===
FROM ubuntu:24.04 AS builder

RUN apt-get update && apt-get install -y \
    g++ \
    gcc \
    make \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Копируем исходники сервера
COPY Server/ ./Server/

# Компиляция SQLite
RUN gcc -O2 -c Server/sqlite3.c -o sqlite3.o

# Компиляция Server.cpp
RUN g++ -std=c++17 -O2 -pthread \
    -IServer \
    -IServer/packages/jwt-cpp.0.7.0/lib/native/include \
    -IServer/packages/PicoJSON.1.3.0/lib/native/include \
    -c Server/Server.cpp -o Server.o

# Компиляция functions.cpp
RUN g++ -std=c++17 -O2 -pthread \
    -IServer \
    -IServer/packages/jwt-cpp.0.7.0/lib/native/include \
    -IServer/packages/PicoJSON.1.3.0/lib/native/include \
    -c Server/functions.cpp -o functions.o

# Компоновка
RUN g++ -pthread \
    Server.o \
    functions.o \
    sqlite3.o \
    -lssl -lcrypto \
    -o auth_server


# === ЭТАП 2: ОБРАЗ ДЛЯ ЗАПУСКА СЕРВЕРА ===
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Копируем исполняемый файл
COPY --from=builder /app/auth_server ./auth_server

# Порт C++ сервера
EXPOSE 8080

CMD ["./auth_server"]