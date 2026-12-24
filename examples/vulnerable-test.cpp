// A deliberately bad C++ program for testing Open Fix.
//
// Every function below contains a classic security mistake on purpose,
// so the scanner has something to find. Do NOT copy this code into a
// real project. The safe version of each idea is in the advice Open
// Fix prints next to the finding.
//
// Build and run (optional, it only prints text):
//   g++ -std=c++17 examples/vulnerable-test.cpp -o vulnerable-test
//   ./vulnerable-test
//
// Scan it with Open Fix:
//   cargo run -- --gui examples/vulnerable-test.cpp

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

// Mistake 1: a real-looking password and token written in the code.
const char* ADMIN_PASSWORD = "admin123";
const char* API_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwx";

// Mistake 2: plain http instead of https.
const char* SERVER_URL = "http://example.com/login";

// Mistake 3: strcpy does not check the destination size.
void copy_name(const char* input) {
    char buffer[16];
    strcpy(buffer, input);
    std::cout << "Hello, " << buffer << "\n";
}

// Mistake 4: sprintf can overflow the buffer too.
std::string make_greeting(const std::string& name) {
    char text[32];
    sprintf(text, "Welcome back, %s!", name.c_str());
    return text;
}

// Mistake 5: SQL query built by gluing strings together.
// An attacker can type something like: ' OR '1'='1
std::string login_query(const std::string& user, const std::string& password) {
    return "SELECT * FROM users WHERE name = '" + user +
           "' AND password = '" + password + "'";
}

// Mistake 6: running a shell command built from user input.
void ping_host(const std::string& host) {
    std::string command = "ping " + host;
    system(command.c_str());
}

// Mistake 7: rand() is predictable, bad for tokens and passwords.
int make_token() {
    srand(42);
    return rand();
}

// Mistake 8: MD5 is a broken hash for passwords.
std::string hash_password(const std::string& password) {
    return "md5(" + password + ")";
}

// Mistake 9: scanf with %s and no width limit.
void read_name() {
    char name[16];
    std::cout << "Your name: ";
    scanf("%s", name);
    std::cout << "Hi, " << name << "\n";
}

int main() {
    std::cout << "Open Fix C++ test program\n";
    std::cout << "Server: " << SERVER_URL << "\n";
    copy_name("Ivan");
    std::cout << make_greeting("Ivan") << "\n";
    std::cout << "Query: " << login_query("ivan", "secret") << "\n";
    std::cout << "Token: " << make_token() << "\n";
    std::cout << "Hash: " << hash_password("secret") << "\n";
    // ping_host() and read_name() are not called here on purpose:
    // they exist so the scanner can find them, not to run them.
    return 0;
}
