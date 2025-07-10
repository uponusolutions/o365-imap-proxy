// Copyright 2022 Linka Cloud  All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package imap

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/commands"
	"github.com/samber/lo"
	"github.com/sirupsen/logrus"

	"go.linka.cloud/o365-imap-proxy/pkg/oauth"
)

const (
	Login      = "LOGIN"
	Capability = "CAPABILITY"
	No         = "NO"
	Ok         = "OK"
)

type Proxy interface {
	Run(ctx context.Context) error
}

func New(tenant, password, clientID, clientSecret string, addr string, tlsConfig *tls.Config) (Proxy, error) {
	if tenant == "" {
		return nil, errors.New("tenant is required")
	}
	if password == "" {
		return nil, errors.New("password is required")
	}
	if clientID == "" {
		return nil, errors.New("clientID is required")
	}
	if clientSecret == "" {
		return nil, errors.New("clientSecret is required")
	}
	if addr == "" {
		if tlsConfig == nil {
			addr = ":143"
		} else {
			addr = ":993"
		}
	}

	auth, err := oauth.New(tenant, clientID, clientSecret)
	if err != nil {
		return nil, err
	}

	return &proxy{
		password: password,
		addr:     addr,
		auth:     auth,
		log:      logrus.StandardLogger().WithField("service", "imap"),
		tls:      tlsConfig,
	}, nil
}

type proxy struct {
	password string
	addr     string
	auth     *oauth.Provider
	log      logrus.FieldLogger
	tls      *tls.Config
}

type state struct {
	authenticating bool
	authenticated  bool
}

func (p *proxy) Run(ctx context.Context) error {
	p.log.Infof("Starting server at %s", p.addr)
	list, err := (&net.ListenConfig{}).Listen(ctx, "tcp", p.addr)
	if err != nil {
		return err
	}
	defer list.Close()

	if p.tls != nil {
		list = tls.NewListener(list, p.tls)
	}

	conns := make(chan net.Conn)
	go func() {
		for {
			conn, err := list.Accept()
			if err != nil {
				p.log.WithError(err).Error("Error accepting connection")
				return
			}
			conns <- conn
		}
	}()

	count := 0
	var mu sync.Mutex
	for {
		select {
		case conn := <-conns:
			go func() {
				defer conn.Close()
				mu.Lock()
				count++
				p.log.WithField("connections", count).Infof("Accepted connection")
				mu.Unlock()
				defer func() {
					mu.Lock()
					count--
					p.log.WithField("connections", count).Infof("Closed connection")
					mu.Unlock()
				}()
				if err := p.handle(ctx, conn); err != nil {
					if !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "connection reset by peer") {
						p.log.WithError(err).Error("Error handling connection")
					}
				}
			}()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (p *proxy) handle(ctx context.Context, client net.Conn) error {
	log := p.log.WithField("client", client.RemoteAddr())
	log.Debugf("Calling upstream server")
	upstream, err := tls.Dial("tcp", "outlook.office365.com:993", &tls.Config{})
	if err != nil {
		log.WithError(err).Error("Error dialing upstream server")
		return err
	}
	defer upstream.Close()

	clientReader := bufio.NewReader(client)
	clientImapReader := imap.NewConn(client, imap.NewReader(nil), imap.NewClientWriter(nil, nil))
	upstreamReader := bufio.NewReader(upstream)
	upstreamImapReader := imap.NewConn(upstream, imap.NewReader(nil), imap.NewClientWriter(nil, nil))
	log.Infof("Start Proxying")
	errs := make(chan error, 2)

	var mu sync.RWMutex
	var state state

	getLoginCmd := func(_ context.Context, user, pass string) (*imap.Command, error) {
		var (
			mailbox string
			parts   = strings.Split(user, `\`)
		)

		switch len(parts) {
		case 1:
			// Username only
			mailbox = user

		case 2:
			// user\shared_mailbox
			user = parts[0]
			mailbox = parts[1]

		case 3:
			// domain\user\shared_mailbox
			return nil, errors.New("passing domain is unsupported")

		default:
			return nil, errors.New("invalid user format found")
		}

		if pass != p.password {
			return nil, errors.New("invalid password found")
		}

		log.Infof("Login attempt for %s", user)

		token, err := p.auth.GetAccessToken()
		if err != nil {
			return nil, err
		}
		xoauth2 := &commands.Authenticate{
			Mechanism:       "XOAUTH2",
			InitialResponse: []byte("user=" + mailbox + "\x01auth=Bearer " + token + "\x01\x01"),
		}

		return xoauth2.Command(), nil
	}
	proxyClient := func() error {
		log := log.WithField("direction", "client->upstream")
		mu.RLock()
		// The cmd parser should stop analysing requests if the client is authenticating
		// because it isn't compatible with all possible requests and destroys them when used.
		// Some clients don't wait and send directly the next commands before the authentication has succeeded,
		// which lead to issues.
		if state.authenticated || state.authenticating {
			mu.RUnlock()
			for {
				bs := make([]byte, 1024)
				i, err := clientReader.Read(bs)
				if err != nil {
					return err
				}
				log.Debugf("Send command to server after authentication started: %v", string(bs[0:i]))

				_, err = upstream.Write(bs[0:i])
				if err != nil {
					return err
				}
			}
		}
		mu.RUnlock()
		fields, err := clientImapReader.ReadLine()
		if err != nil && !imap.IsParseError(err) {
			return err
		}
		cmd := &imap.Command{}
		if err := cmd.Parse(fields); err != nil {
			return err
		}

		if cmd.Name == Login {
			log.Debugf("LOGIN command received: %v", cmd.Arguments)
			mu.Lock()
			state.authenticating = true
			mu.Unlock()

			if len(cmd.Arguments) != 2 {
				log.Infof("LOGIN command received with invalid number of arguments")
				return errors.New("login: invalid number of arguments")
			}

			xoauth2, err := getLoginCmd(ctx, cmd.Arguments[0].(string), cmd.Arguments[1].(string))
			if err != nil {
				log.Infof("LOGIN command received with invalid credentials")
				return fmt.Errorf("login: invalid credentials: %w", err)
			}
			xoauth2.Tag = cmd.Tag
			cmd = xoauth2
		}

		log.WithField("command", cmd.Name).WithField("tag", cmd.Tag).Debugf("Send command to server: %v %v", cmd.Name, cmd.Arguments)
		if err := cmd.WriteTo(upstreamImapReader.Writer); err != nil {
			return err
		}
		return nil
	}
	proxyUpstream := func() error {
		log := log.WithField("direction", "upstream->client")
		mu.RLock()
		if state.authenticated {
			mu.RUnlock()

			for {
				bs := make([]byte, 1024)
				i, err := upstreamReader.Read(bs)
				if err != nil {
					return err
				}
				log.Debugf("Send command to client after authentication: %v", string(bs[0:i]))

				_, err = client.Write(bs[0:i])
				if err != nil {
					return err
				}
			}
		}
		mu.RUnlock()
		fields, err := upstreamImapReader.ReadLine()
		if err != nil && !imap.IsParseError(err) {
			return err
		}
		cmd := imap.Command{}
		if err := cmd.Parse(fields); err != nil {
			return err
		}
		switch cmd.Name {
		case Capability:
			cmd.Arguments = lo.Filter(cmd.Arguments, func(v any, _ int) bool {
				return !strings.HasPrefix(v.(string), "AUTH=")
			})
			cmd.Arguments = append(cmd.Arguments, "AUTH=PLAIN")
		case No:
			log.Debugf("NO: %v", cmd.Arguments)
			mu.Lock()
			state.authenticating = false
			mu.Unlock()
		case Ok:
			mu.Lock()
			if state.authenticating && len(cmd.Arguments) > 0 && cmd.Arguments[0] == "AUTHENTICATE" {
				state.authenticating = false
				state.authenticated = true
			}
			mu.Unlock()
		}
		log.WithField("command", cmd.Name).WithField("tag", cmd.Tag).Debugf("Send command to client: %v %v", cmd.Name, cmd.Arguments)
		if err := cmd.WriteTo(clientImapReader.Writer); err != nil {
			return err
		}
		return nil
	}

	// proxy upstream loop
	go func() {
		for {
			if err := proxyUpstream(); err != nil {
				errs <- err
				return
			}
		}
	}()
	// proxy client loop
	go func() {
		for {
			if err := proxyClient(); err != nil {
				errs <- err
				return
			}
		}
	}()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
