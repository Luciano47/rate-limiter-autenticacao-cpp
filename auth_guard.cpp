// auth_guard.cpp — Rate limiter para autenticação (anti-brute force)
// Compilar: g++ -O2 -std=c++17 auth_guard.cpp -o auth_guard
//
// Serviço local (UDP 127.0.0.1:9090): a aplicação de login avisa cada
// tentativa e recebe ALLOW ou DENY.
//   Enviar:  "<ip> fail"     (tentativa recusada)
//            "<ip> success"  (login aceito — zera o contador)
//   Receber: "ALLOW" ou "DENY"
//
// Regra: 5 falhas em 5 minutos bloqueiam o IP por 15 minutos.
// ATENÇÃO: escuta só em localhost de propósito — quem pode falar com
// o guard pode forjar tentativas; nunca exponha esta porta na rede.

#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>

struct Attempt {
    int count = 0;
    std::chrono::steady_clock::time_point first{};
    std::chrono::steady_clock::time_point bannedUntil{};
};

class AuthGuard {
    std::unordered_map<std::string, Attempt> attempts;
    std::mutex mtx;
    static constexpr int MAX_ATTEMPTS = 5;
    static constexpr int WINDOW_SECONDS = 300;  // 5 minutos
    static constexpr int BAN_SECONDS = 900;     // 15 minutos
    static constexpr size_t MAX_IPS = 100000;   // teto contra estouro de memória

    // Remove registros vencidos para o mapa não crescer sem limite.
    void limparVencidos(std::chrono::steady_clock::time_point now) {
        for (auto it = attempts.begin(); it != attempts.end();) {
            bool banVencido = it->second.bannedUntil <= now;
            auto idade = std::chrono::duration_cast<std::chrono::seconds>(
                             now - it->second.first)
                             .count();
            if (banVencido && idade > WINDOW_SECONDS)
                it = attempts.erase(it);
            else
                ++it;
        }
    }

public:
    bool allow(const std::string& ip, bool success) {
        std::lock_guard<std::mutex> lock(mtx);
        auto now = std::chrono::steady_clock::now();
        auto it = attempts.find(ip);

        // Bloqueio vigente vale para tudo — inclusive "success" forjado
        // para tentar limpar o próprio banimento.
        if (it != attempts.end() && it->second.bannedUntil > now)
            return false;

        if (success) {
            attempts.erase(ip);
            return true;
        }

        if (attempts.size() >= MAX_IPS) limparVencidos(now);

        Attempt& a = attempts[ip];
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                           now - a.first)
                           .count();
        if (a.count == 0 || elapsed > WINDOW_SECONDS) {
            a.first = now;
            a.count = 1;
            a.bannedUntil = {};
            return true;
        }

        ++a.count;
        if (a.count >= MAX_ATTEMPTS) {
            a.bannedUntil = now + std::chrono::seconds(BAN_SECONDS);
            std::cout << "[BLOQUEADO] IP " << ip << " (" << a.count
                      << " falhas em " << WINDOW_SECONDS
                      << "s; banido por " << BAN_SECONDS << "s)" << std::endl;
            return false;
        }
        return true;
    }
};

static std::string aparar(const std::string& s) {
    size_t ini = s.find_first_not_of(" \t\r\n");
    if (ini == std::string::npos) return "";
    size_t fim = s.find_last_not_of(" \t\r\n");
    return s.substr(ini, fim - ini + 1);
}

static bool ipValido(const std::string& ip) {
    in_addr v4{};
    in6_addr v6{};
    return inet_pton(AF_INET, ip.c_str(), &v4) == 1 ||
           inet_pton(AF_INET6, ip.c_str(), &v6) == 1;
}

int main(int argc, char* argv[]) {
    // Modo teste: simula tentativas sem rede e prova a regra.
    if (argc > 1 && std::string(argv[1]) == "--teste") {
        AuthGuard guard;
        auto mostrar = [](const std::string& rotulo, bool ok) {
            std::cout << rotulo << ": " << (ok ? "ALLOW" : "DENY") << "\n";
        };
        for (int i = 1; i <= 7; ++i)
            mostrar("falha " + std::to_string(i) + " do atacante",
                    guard.allow("45.155.204.7", false));
        mostrar("success forjado durante o ban",
                guard.allow("45.155.204.7", true));
        mostrar("IP normal, falha 1", guard.allow("189.40.10.5", false));
        mostrar("IP normal, success (zera contador)",
                guard.allow("189.40.10.5", true));
        mostrar("IP normal, falha apos success",
                guard.allow("189.40.10.5", false));
        return 0;
    }

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        std::perror("socket");
        return 1;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9090);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::perror("bind");
        return 1;
    }

    AuthGuard guard;
    std::cout << "Auth guard escutando em 127.0.0.1:9090" << std::endl;

    char buf[256];
    while (true) {
        sockaddr_in cli{};
        socklen_t cl = sizeof(cli);
        ssize_t n = recvfrom(sock, buf, sizeof(buf) - 1, 0,
                             reinterpret_cast<sockaddr*>(&cli), &cl);
        if (n <= 0) continue;
        buf[n] = 0;

        std::string msg = aparar(std::string(buf, static_cast<size_t>(n)));
        auto pos = msg.find(' ');
        if (pos == std::string::npos) continue;
        std::string ip = msg.substr(0, pos);
        std::string resultado = aparar(msg.substr(pos + 1));
        if (!ipValido(ip)) continue;
        if (resultado != "success" && resultado != "fail") continue;

        bool ok = guard.allow(ip, resultado == "success");
        const char* resposta = ok ? "ALLOW" : "DENY";
        sendto(sock, resposta, ok ? 5 : 4, 0,
               reinterpret_cast<sockaddr*>(&cli), cl);
    }
}
