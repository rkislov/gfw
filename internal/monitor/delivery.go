package monitor

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/gfw/internal/siem"
)

type Config struct {
	Revision     int64  `json:"revision"`
	AutoServices bool   `json:"auto_services"`
	AutoIDS      bool   `json:"auto_ids"`
	AutoFESS     bool   `json:"auto_fess"`
	CertDays     int    `json:"cert_days"`
	QueuePercent int    `json:"queue_percent"`
	Telegram     bool   `json:"telegram"`
	Token        string `json:"token,omitempty"`
	Chat         string `json:"chat"`
	Email        bool   `json:"email"`
	SMTP         string `json:"smtp"`
	SMTPMode     string `json:"smtp_mode"`
	User         string `json:"user"`
	Password     string `json:"password,omitempty"`
	From         string `json:"from"`
	To           string `json:"to"`
	SIEM         bool   `json:"siem"`
}

func Channels() []string { return []string{"telegram", "smtp", "siem"} }
func (c Config) Enabled(ch string) bool {
	switch ch {
	case "telegram":
		return c.Telegram
	case "smtp":
		return c.Email
	case "siem":
		return c.SIEM
	}
	return false
}
func (c Config) Auto(id string) bool {
	switch id {
	case "services":
		return c.AutoServices
	case "ids":
		return c.AutoIDS
	case "fess":
		return c.AutoFESS
	}
	return false
}
func (c Config) sameTarget(old Config, ch string) bool {
	switch ch {
	case "telegram":
		return old.Chat == c.Chat && old.Token == c.Token
	case "smtp":
		return old.SMTP == c.SMTP && old.To == c.To && old.From == c.From && old.User == c.User
	case "siem":
		return true
	}
	return false
}

var bot = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{20,128}$`)
var chat = regexp.MustCompile(`^(-?[0-9]{1,20}|@[a-zA-Z0-9_]{5,64})$`)

func (c Config) Validate() error {
	if c.CertDays < 1 || c.CertDays > 365 || c.QueuePercent < 1 || c.QueuePercent > 100 {
		return errors.New("проверьте пороги срока сертификатов и очередей")
	}
	if c.Telegram && (c.Token == "" || c.Chat == "") || c.Token != "" && !bot.MatchString(c.Token) || c.Chat != "" && !chat.MatchString(c.Chat) {
		return errors.New("проверьте токен Telegram и ID чата")
	}
	for _, s := range []string{c.SMTP, c.SMTPMode, c.User, c.From, c.To, c.Password} {
		if len(s) > 512 || strings.ContainsAny(s, "\r\n\x00") {
			return errors.New("недопустимые параметры SMTP")
		}
	}
	if c.Email {
		host, port, err := net.SplitHostPort(c.SMTP)
		p, e := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || e != nil || p == 0 || strings.ContainsAny(host, " /@") || (c.SMTPMode != "tls" && c.SMTPMode != "starttls") {
			return errors.New("укажите SMTP-сервер с портом и режим TLS")
		}
		for _, s := range []string{c.From, c.To} {
			addr, e := mail.ParseAddress(s)
			if e != nil || addr.Address != s {
				return errors.New("укажите по одному почтовому адресу отправителя и получателя")
			}
		}
		if (c.User == "") != (c.Password == "") {
			return errors.New("для SMTP укажите и логин, и пароль")
		}
	}
	return nil
}

var ErrDelivery = errors.New("не удалось отправить уведомление")

func Send(ctx context.Context, c Config, ch string, e Event, dest siem.Destination, version string) error {
	if !c.Enabled(ch) {
		return ErrDelivery
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	host, _ := os.Hostname()
	kind := map[string]string{"incident": "Сбой", "recovered": "Восстановление", "failed": "Ошибка перезапуска", "test": "Тест"}[e.Kind]
	title := "GFW · " + host + " · " + kind + " · " + e.Name
	body := title + "\n" + e.Detail + "\n" + e.At.UTC().Format(time.RFC3339)
	var err error
	switch ch {
	case "telegram":
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		err = telegram(ctx, client, c, body)
	case "smtp":
		err = sendMail(ctx, c, title, body, &tls.Config{MinVersion: tls.VersionTLS12})
	case "siem":
		severity := 3
		if e.Kind == "incident" || e.Kind == "failed" {
			severity = 7
		}
		msg := siem.Event(host, e.At.Format(time.RFC3339Nano), version, "gfw.monitor."+e.Kind, "Service monitor", severity,
			siem.Field{Key: "externalId", Value: strconv.FormatInt(e.ID, 10)}, siem.Field{Key: "cs1Label", Value: "Component"}, siem.Field{Key: "cs1", Value: e.Name}, siem.Field{Key: "msg", Value: e.Detail})
		err = dest.Send(ctx, []string{msg})
	}
	// Network errors may include a URL containing the bot token or SMTP data.
	if err != nil {
		return ErrDelivery
	}
	return nil
}
func telegram(ctx context.Context, client *http.Client, c Config, text string) error {
	data, _ := json.Marshal(map[string]string{"chat_id": c.Chat, "text": text})
	req, err := http.NewRequestWithContext(ctx, "POST", "https://api.telegram.org/bot"+c.Token+"/sendMessage", bytes.NewReader(data))
	if err != nil {
		return ErrDelivery
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := client.Do(req)
	if err != nil {
		return ErrDelivery
	}
	defer r.Body.Close()
	var reply struct {
		OK bool `json:"ok"`
	}
	if r.StatusCode != 200 || json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&reply) != nil || !reply.OK {
		return ErrDelivery
	}
	return nil
}

func sendMail(ctx context.Context, c Config, title, body string, tc *tls.Config) error {
	host, _, err := net.SplitHostPort(c.SMTP)
	if err != nil {
		return err
	}
	tc.ServerName = host
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.SMTP)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if end, ok := ctx.Deadline(); ok {
		conn.SetDeadline(end)
	}
	var stream net.Conn = conn
	if c.SMTPMode == "tls" {
		stream = tls.Client(conn, tc)
	}
	cl, err := smtp.NewClient(stream, host)
	if err != nil {
		return err
	}
	defer cl.Close()
	if c.SMTPMode == "starttls" {
		if err = cl.StartTLS(tc); err != nil {
			return err
		}
	}
	if _, secure := cl.TLSConnectionState(); !secure {
		return ErrDelivery
	}
	if c.User != "" {
		if err = cl.Auth(smtp.PlainAuth("", c.User, c.Password, host)); err != nil {
			return err
		}
	}
	if err = cl.Mail(c.From); err != nil {
		return err
	}
	if err = cl.Rcpt(c.To); err != nil {
		return err
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nDate: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n", c.From, c.To, time.Now().Format(time.RFC1123Z), mime.BEncoding.Encode("UTF-8", title))
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	for len(encoded) > 0 {
		n := min(76, len(encoded))
		if _, err = io.WriteString(w, encoded[:n]+"\r\n"); err != nil {
			return err
		}
		encoded = encoded[n:]
	}
	if err = w.Close(); err != nil {
		return err
	}
	_ = cl.Quit()
	return nil
}
