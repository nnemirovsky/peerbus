package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// topic implements `peerbus topic create|info|list`.
func (a *app) topic(ctx context.Context, args []string) error {
	const usage = "topic create NAME | info NAME | list [PREFIX]"
	if len(args) == 0 {
		return usagef("usage: %s %s", programName, usage)
	}
	switch args[0] {
	case "create":
		return a.topicCreate(ctx, args[1:])
	case "info":
		return a.topicInfo(ctx, args[1:])
	case "list":
		return a.topicList(ctx, args[1:])
	}
	return usagef("unknown topic command %q: usage: %s %s", args[0], programName, usage)
}

func (a *app) topicCreate(ctx context.Context, args []string) error {
	fs := a.flagSet("topic create", "topic create NAME")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	if err := wire.ValidateTopic(pos[0]); err != nil {
		return usagef("%v", err)
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	reply, err := c.client.TopicEnsure(ctx, wire.TopicRequest{Topic: pos[0]})
	if err != nil {
		return apiFail(err, "cannot create the topic %s", pos[0])
	}
	verb := "topic exists"
	if reply.Created {
		verb = "created topic"
	}
	_, err = fmt.Fprintf(a.stdout(), "%s %s\n", verb, reply.Topic.Name)
	return err
}

func (a *app) topicInfo(ctx context.Context, args []string) error {
	fs := a.flagSet("topic info", "topic info NAME")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	if err := wire.ValidateTopic(pos[0]); err != nil {
		return usagef("%v", err)
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	reply, err := c.client.TopicInfo(ctx, wire.TopicRequest{Topic: pos[0]})
	if err != nil {
		return apiFail(err, "cannot read the topic %s", pos[0])
	}
	t := reply.Topic
	_, err = fmt.Fprintf(a.stdout(), "topic:    %s\ncreated:  %s by %s\nhead:     %d\nactivity: %s\n",
		t.Name, t.CreatedAt.UTC().Format(time.RFC3339), t.CreatedBy, t.Head, t.LastActivityAt.UTC().Format(time.RFC3339))
	return err
}

func (a *app) topicList(ctx context.Context, args []string) error {
	fs := a.flagSet("topic list", "topic list [PREFIX]")
	pos, err := parseMixed(fs, args, 0)
	if err != nil {
		return err
	}
	prefix := ""
	if len(pos) == 1 {
		prefix = pos[0]
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	reply, err := c.client.TopicList(ctx, wire.TopicListRequest{Prefix: prefix})
	if err != nil {
		return apiFail(err, "cannot list the topics")
	}
	for _, t := range reply.Topics {
		_, _ = fmt.Fprintf(a.stdout(), "%-40s head %d, last activity %s\n", t.Name, t.Head, t.LastActivityAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// validFrom reports whether from is a form of the subscribe `from` member.
func validFrom(from string) bool {
	switch {
	case from == wire.FromStart, from == wire.FromEnd:
		return true
	case strings.HasPrefix(from, wire.FromSeqPrefix):
		n, err := strconv.ParseInt(strings.TrimPrefix(from, wire.FromSeqPrefix), 10, 64)
		return err == nil && n >= 0
	case strings.HasPrefix(from, wire.FromSessionPrefix):
		return wire.ValidateSessionName(strings.TrimPrefix(from, wire.FromSessionPrefix)) == nil
	}
	return false
}

// subscribe implements `peerbus subscribe`.
func (a *app) subscribe(ctx context.Context, args []string) error {
	fs := a.flagSet("subscribe", "subscribe TOPIC [--from start|end|seq:N|session:NAME]")
	from := fs.String("from", "", "where to start reading: start, end, seq:N or session:NAME")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	if err := wire.ValidateTopic(pos[0]); err != nil {
		return usagef("%v", err)
	}
	if *from != "" && !validFrom(*from) {
		return usagef("--from must be start, end, seq:N or session:NAME, got %q", *from)
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	session, err := c.session()
	if err != nil {
		return err
	}
	reply, err := c.client.Subscribe(ctx, wire.SubscribeRequest{Session: session, Topic: pos[0], From: *from})
	if err != nil {
		return apiFail(err, "cannot subscribe to %s", pos[0])
	}
	s := reply.Subscription
	_, err = fmt.Fprintf(a.stdout(), "subscribed %s to %s: cursor %d, head %d, unread %d\n",
		session, logLabel(s.Log), s.Cursor, s.Head, s.Unread)
	return err
}

// unsubscribe implements `peerbus unsubscribe`.
func (a *app) unsubscribe(ctx context.Context, args []string) error {
	fs := a.flagSet("unsubscribe", "unsubscribe TOPIC")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	if err := wire.ValidateTopic(pos[0]); err != nil {
		return usagef("%v", err)
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	session, err := c.session()
	if err != nil {
		return err
	}
	if err := c.client.Unsubscribe(ctx, wire.UnsubscribeRequest{Session: session, Topic: pos[0]}); err != nil {
		return apiFail(err, "cannot unsubscribe from %s", pos[0])
	}
	_, err = fmt.Fprintf(a.stdout(), "unsubscribed %s from topic %s\n", session, pos[0])
	return err
}
