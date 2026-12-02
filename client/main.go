package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"strings"
)

const (
	serverAddr = "127.0.0.1:8443"
	caFile     = "certs/ca.crt"
	clientCert = "certs/client.crt"
	clientKey  = "certs/client.key"
	alert      = "CRITICAL_ERROR: Database connection timeout on node-04"
)

func main() {
	fmt.Println("=== Агент диспетчеризації (mTLS Client) ===")

	cert, err := tls.LoadX509KeyPair(clientCert, clientKey)
	if err != nil {
		log.Fatalf("[КЛІЄНТ] Не вдалося завантажити сертифікат: %v", err)
	}
	fmt.Println("[КЛІЄНТ] Завантажено сертифікат клієнта:", clientCert)

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		log.Fatalf("[КЛІЄНТ] Не вдалося прочитати CA: %v", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		log.Fatal("[КЛІЄНТ] Некоректний файл CA")
	}

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		MinVersion:   tls.VersionTLS12,
	}

	fmt.Println("[КЛІЄНТ] Підключення до шлюзу", serverAddr+"...")
	conn, err := tls.Dial("tcp", serverAddr, cfg)
	if err != nil {
		log.Fatalf("[КЛІЄНТ] Помилка підключення: %v", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	fmt.Println("[КЛІЄНТ] mTLS-рукостискання успішне. Використано протокол", tls.VersionName(state.Version))

	fmt.Println("[КЛІЄНТ] Відправка алерту:", alert)
	if _, err := conn.Write([]byte(alert + "\n")); err != nil {
		log.Fatalf("[КЛІЄНТ] Помилка відправки: %v", err)
	}

	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && reply == "" {
		log.Fatalf("[КЛІЄНТ] Помилка читання відповіді: %v", err)
	}
	fmt.Println("[КЛІЄНТ] Відповідь від сервера:", strings.TrimSpace(reply))
	fmt.Println("[КЛІЄНТ] Сесію успішно завершено.")
}
