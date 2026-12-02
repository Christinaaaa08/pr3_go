package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
)

const (
	addr       = ":8443"
	caFile     = "certs/ca.crt"
	serverCert = "certs/server.crt"
	serverKey  = "certs/server.key"
)

func main() {
	fmt.Println("=== Захищений шлюз критичних сповіщень (mTLS: 8443) ===")

	cert, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		log.Fatalf("[СЕРВЕР] Не вдалося завантажити ключі сервера: %v", err)
	}

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		log.Fatalf("[СЕРВЕР] Не вдалося прочитати CA: %v", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		log.Fatal("[СЕРВЕР] Некоректний файл CA")
	}
	fmt.Println("[СЕРВЕР] Пул CA завантажено:", caFile)

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}

	listener, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		log.Fatalf("[СЕРВЕР] Не вдалося відкрити порт: %v", err)
	}
	defer listener.Close()
	fmt.Println("[СЕРВЕР] Слухач mTLS відкрито на порту", addr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("[СЕРВЕР] Помилка прийому: %v", err)
			continue
		}
		go handle(conn)
	}
}

func handle(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()

	tlsConn := conn.(*tls.Conn)
	if err := tlsConn.Handshake(); err != nil {
		fmt.Printf("[ВІДХИЛЕНО] %s: помилка TLS-рукостискання: %v\n", remote, err)
		return
	}
	fmt.Printf("[ПІДКЛЮЧЕННЯ] Встановлено TLS-з'єднання від %s\n", remote)

	msg, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && msg == "" {
		fmt.Printf("[ПОМИЛКА] Читання від %s: %v\n", remote, err)
		return
	}
	fmt.Printf("[ПОВІДОМЛЕННЯ] Отримано інцидент: %s\n", strings.TrimSpace(msg))

	reply := "[SERVER]: ALERT RECEIVED AND VERIFIED"
	if _, err := conn.Write([]byte(reply + "\n")); err != nil {
		fmt.Printf("[ПОМИЛКА] Відправка відповіді: %v\n", err)
		return
	}
	fmt.Println("[ВІДПОВІДЬ] Клієнту надіслано статус:", reply)
}
