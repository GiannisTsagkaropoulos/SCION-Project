package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"

	"gitlab.inf.ethz.ch/PRV-PERRIG/netsec-course/project-scion/lib"
)

// The local IP address of your endhost.
// It matches the IP address of the SCION daemon you should use for this run.
var local string

// The remote SCION address of the verifier application.
var remote snet.UDPAddr

// The port of your SCION daemon.
const daemonPort = 30255
const rcvBufLimit = 65535

func main() {
	// DO NOT MODIFY THIS FUNCTION
	err := log.Setup(log.Config{
		Console: log.ConsoleConfig{
			Level:           "DEBUG",
			StacktraceLevel: "none",
		},
	})
	if err != nil {
		fmt.Println(serrors.WrapStr("setting up logging", err))
	}
	flag.StringVar(&local, "local", "", "The local IP address which is the same IP as the IP of the local SCION daemon")
	flag.Var(&remote, "remote", "The address of the validator")
	flag.Parse()

	realMain()
}

func realMain() {
	// You can modify this function if you want
	tests := []func() error{
		Test01,
		Test02,
		Test10,
		Test11,
		Test12,
		Test20,
		Test30,
		Test31,
		Test32,
		Test33,
		Test40,
		Test50,
	}
	runTest := func(f func() error, test_name string) {
		defer func() {
			if r := recover(); r != nil {
				log.Error("Recovered from error", "err", r)
			}
		}()
		fmt.Sprintf("-------Running test: %s -------", test_name)
		if err := f(); err != nil {
			log.Error("Error while running test", "err", err)
		}
	}
	for _, test := range tests {
		runTest(test, fmt.Sprintf("%s", test))
	}
}

func retrievePaths(scionDaemon daemon.Connector, remote addr.IA, ctx context.Context) ([]snet.Path, error) {
	localIA, err := scionDaemon.LocalIA(ctx)
	if err != nil {
		return nil, fmt.Errorf("Error while retrieving local IA: %w", err)
	}

	flags := daemon.PathReqFlags{
		Refresh: true,
		Hidden: true,
		FetchFabridDetachedMaps: true,
	}

	paths, err := scionDaemon.Paths(ctx, remote, localIA, flags)
	if err != nil {
			return nil, fmt.Errorf("Error while retrieving paths: %w", err)
	}

	if len(paths) == 0 {
			return nil, fmt.Errorf("0 paths retrieved")
	}

	return paths, nil
}

func connectToVerifier(ctx context.Context, scionDaemon daemon.Connector, path snet.Path) (*snet.Conn, error) {
	socketFactory := snet.SCIONNetwork{Topology: scionDaemon}

	remoteAddr := remote
	remoteAddr.Path = path.Dataplane()
	nextHop := path.UnderlayNextHop()
	if nextHop == nil {
		log.Error("No next hop found")
	}
	remoteAddr.NextHop = nextHop

	listenAddr := net.UDPAddr{
		IP: net.ParseIP(local),
		Port: 31000,
	}

	conn, err := socketFactory.Dial(ctx, "udp", &listenAddr, &remoteAddr)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return nil, err
	}

	return conn, nil
}

func sendMessage(verifierConn *snet.Conn, msg lib.Test) {
	bytesMsg, err := json.Marshal(msg)
	if err != nil {
		log.Error("Message serialization failed:", err)
	}

	_, err = verifierConn.Write(bytesMsg)
	if err != nil {
		log.Error("Failed to send message to verifier", "err", err)
	}
}

func receiveMessage(verifierConn *snet.Conn) lib.TestResult{
	rcvBuf := make([]byte, rcvBufLimit)

	bytesRead, err := verifierConn.Read(rcvBuf)
	if err != nil {
			log.Error("Error while receiving message from verifier", "err", err)
	}

	var msg lib.TestResult

	err = json.Unmarshal(rcvBuf[:bytesRead], &msg)
	if err != nil {
		log.Error("Failed to parse received message's bytes", "err", err)
	}

	return msg
}

func Test01() error {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Second*1000))
	defer cancel()
	
	daemonAddress := fmt.Sprintf("[%s]:%d", local, daemonPort)
	scionDaemon, err := daemon.NewService(daemonAddress).Connect(ctx)
	if err != nil {
		log.Error("Error while connecting to SCION daemon", "err", err)
		return err 
	}
	log.Info("Successful connection to daemon");
	defer scionDaemon.Close()

	// path selection
	var paths []snet.Path
	paths, err = retrievePaths(scionDaemon, remote.IA, ctx)
	if err != nil {
		log.Error("Error retrieving paths", "err", err)
		return err
	}
	
	// Choosing first path bcs it does not matter in this test
	targetPath := paths[0]

	verifierConn, err := connectToVerifier(ctx, scionDaemon, targetPath)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return err 
	}	
	defer verifierConn.Close()
	
	msg01 := lib.Test{
		ID:      lib.BasicConnectivityTest,
		Payload: nil,
	}

	sendMessage(verifierConn, msg01)
	res := receiveMessage(verifierConn)
	
	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 01 failed: %s", res.State)
	}

	log.Info("Test 01 passed")
	return nil
}

func Test02() error {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Second*1000))
	defer cancel()
	
	daemonAddress := fmt.Sprintf("[%s]:%d", local, daemonPort)
	scionDaemon, err := daemon.NewService(daemonAddress).Connect(ctx)
	if err != nil {
		log.Error("Error while connecting to SCION daemon", "err", err)
		return err 
	}
	log.Info("Successful connection to daemon");
	defer scionDaemon.Close()

	var paths []snet.Path
	paths, err = retrievePaths(scionDaemon, remote.IA, ctx)
	if err != nil {
		log.Error("Error retrieving paths", "err", err)
		return err
	}
	
	// Starting with 1st path
	targetPath := paths[0]

	verifierConn, err := connectToVerifier(ctx, scionDaemon, targetPath)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return err 
	}	

	var msg lib.Test
	var res lib.TestResult

	msg = lib.Test{
			ID:      lib.BasicMultipathTest,
			Payload: nil,
	}

	sendMessage(verifierConn, msg)
	res = receiveMessage(verifierConn)
	verifierConn.Close()

	var msgesToSend int 

		switch v := res.Payload.(type) {
		case int:
				msgesToSend = v
		case float64:
				msgesToSend = int(v)
		default:
				return fmt.Errorf("unexpected payload type: %T", res.Payload)
	}
	log.Info("Checking paths received and asked", "requested", msgesToSend, "available", len(paths))

	if msgesToSend > len(paths) {
		log.Error(
				"Verifier asks to test more paths than number received",
				"requested", msgesToSend,
				"available", len(paths),
		)
		return fmt.Errorf("Verifier requested %d paths, but only %d are available", msgesToSend, len(paths))
	}

	for i := 1; i <= msgesToSend; i++ {
			targetPath := paths[i]

			verifierConn, err := connectToVerifier(ctx, scionDaemon, targetPath)
				if err != nil {
					log.Error("Error while connecting to SCION daemon", "err", err)
					return err 
				}

			msg := lib.Test{
					ID:      lib.BasicMultipathTest,
					Payload: nil,
			}

			sendMessage(verifierConn, msg)
			res = receiveMessage(verifierConn)
			verifierConn.Close()
	}

	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 02 failed: %s", res.State)
	}

	log.Info("Test 02 passed")
	return nil
}

func Test10() error {
	// TODO
	return nil
}

func Test11() error {
	// TODO
	return nil
}

func Test12() error {
	// TODO
	return nil
}

func Test20() error {
	// TODO
	return nil
}

func Test30() error {
	// TODO
	return nil
}

func Test31() error {
	// TODO
	return nil
}

func Test32() error {
	// TODO
	return nil
}

func Test33() error {
	// TODO
	return nil
}

func Test40() error {
	// TODO
	return nil
}

func Test50() error {
	// TODO
	return nil
}
