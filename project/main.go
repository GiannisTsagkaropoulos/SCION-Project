package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/common"
	"github.com/scionproto/scion/pkg/private/serrors"
	slpathscion "github.com/scionproto/scion/pkg/slayers/path/scion"
	"github.com/scionproto/scion/pkg/snet"
	scionpath "github.com/scionproto/scion/pkg/snet/path"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
	"github.com/scionproto/scion/private/path/fabridquery"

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
		return nil, fmt.Errorf("no next hop found") 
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

type CarbonIntensityResult struct {
    HopsMissingCarbonInfo int
    TotalCarbonFootprint int64
}

func ReduceCarbon(carbonIntensity []int64, initial CarbonIntensityResult) CarbonIntensityResult {
	acc := initial

	for _, intensity := range carbonIntensity {
		if intensity < 0 {
				acc.HopsMissingCarbonInfo++
		} else {
				acc.TotalCarbonFootprint += intensity
		}
	}

	return acc
}

func findLowestCarbonIntensityPath(paths []snet.Path) int {
	  bestIndex := -1
    bestResult := CarbonIntensityResult{
        HopsMissingCarbonInfo: math.MaxInt,
        TotalCarbonFootprint:  0,
    }

	for i, path := range paths {
		metadata := path.Metadata()

		var result CarbonIntensityResult
		result = ReduceCarbon(metadata.CarbonIntensity,CarbonIntensityResult{})

		// Prefer path with fewer hops missing carbon info
		if result.HopsMissingCarbonInfo < bestResult.HopsMissingCarbonInfo {
				bestIndex = i
				bestResult = result
				continue
		}

		// If missing hops is equal, prefer path with lowest carbon footprint
		if result.HopsMissingCarbonInfo == bestResult.HopsMissingCarbonInfo &&
				result.TotalCarbonFootprint < bestResult.TotalCarbonFootprint {
				bestIndex = i
				bestResult = result
		}
	}

  return bestIndex
}

type BandwidthLatency struct {
    HopsMissingLatency int
    HopsMissingBandwidth int
    PathLength int
    PathLatency time.Duration
    PathBandwidth uint64
    InterfaceIDs []common.IFIDType
}


func compareInterfaceIDs(id1 []common.IFIDType, id2 []common.IFIDType) bool {
	l1 := len(id1)
	l2 := len(id2)
    for i := 0; i < l1 && i < l2; i++ {
        if id1[i] != id2[i] {
            return id1[i] < id2[i]
        }
    }

    return l1 < l2
}



func ReduceLatency(metadata *snet.PathMetadata, initial BandwidthLatency) BandwidthLatency {
	acc := initial
	if metadata == nil {
    acc.HopsMissingLatency = math.MaxInt
    acc.HopsMissingBandwidth = math.MaxInt
    return acc
}

	acc.PathLength = len(metadata.Interfaces)
	
	for _, iface := range metadata.Interfaces {
			acc.InterfaceIDs = append(acc.InterfaceIDs, iface.ID)
	}

	expectedHops := len(metadata.Interfaces) - 1
	if expectedHops < 0 {
		expectedHops = 0
	}

	for i := 0; i < expectedHops; i++ {
		if i >= len(metadata.Latency) ||
				metadata.Latency[i] < 0 {
				acc.HopsMissingLatency++
		} else {
			acc.PathLatency += metadata.Latency[i]
		}
	}
	
	
	bandwidths := metadata.Bandwidth
	for _, bw := range bandwidths {
		if bw == 0 {
			acc.HopsMissingBandwidth++
		} else {
			if bw < acc.PathBandwidth {
				acc.PathBandwidth = bw
			}
		}
	}

	return acc
}

func findBestLatencyBandwidthPath(paths []snet.Path, maxLatency int) int {
	// Latency in paths are in nanosecond count, and our maxLatency is in milliseconds
	latencyLimit := time.Duration(maxLatency) * time.Millisecond

	bestIndex := -1
	bestResult := BandwidthLatency{
		HopsMissingLatency: math.MaxInt,
		HopsMissingBandwidth: math.MaxInt,
		PathLength: math.MaxInt,
		PathLatency: 0,
		PathBandwidth: math.MaxUint64,
		InterfaceIDs: nil,
	}

	for i, path := range paths {
		var acc BandwidthLatency
		acc = BandwidthLatency{
			HopsMissingLatency: math.MaxInt,
			HopsMissingBandwidth: math.MaxInt,
			PathLength: math.MaxInt,
			PathLatency: 0,
			PathBandwidth: math.MaxUint64,
		}
		result := ReduceLatency(path.Metadata(),acc)

		// Hard latency constraint
		if result.PathLatency > latencyLimit {
				continue
		}

		// Prefer fewer missing latency hops
		if result.HopsMissingLatency > bestResult.HopsMissingLatency {
				continue
		}

		if result.HopsMissingLatency < bestResult.HopsMissingLatency {
				bestIndex = i
				bestResult = result
				continue
		}

		// Prefer higher bandwidth
		if result.PathBandwidth < bestResult.PathBandwidth {
				continue
		}

		if result.PathBandwidth > bestResult.PathBandwidth {
				bestIndex = i
				bestResult = result
				continue
		}

		// Prefer shortest path
		if result.PathLength > bestResult.PathLength {
				continue
		}

		if result.PathLength < bestResult.PathLength {
				bestIndex = i
				bestResult = result
				continue
		}

		// Prefer lexicographically lower interface IDs
		if compareInterfaceIDs(result.InterfaceIDs, bestResult.InterfaceIDs) {
				bestIndex = i
				bestResult = result
		}
	}

	return bestIndex
}

type GeoFencingRule struct {
	Mode      string   `json:"Mode"`
	Countries []string `json:"Countries"`
}

func isCoordValid(coord snet.GeoCoordinates, mode string, countries []string) bool {
    countryCode := coord.Address 

    isIn := false
    for _, country := range countries {
        if countryCode == country {
            isIn = true
            break
        }
    }

    switch mode {
    case "inside":
        return isIn
    case "outside":
        return !isIn
    default:
        return false
    }
}

func isPathValid(coords []snet.GeoCoordinates, mode string, countries []string) bool {
    for _, coord := range coords {
        if !isCoordValid(coord, mode, countries) {
            return false
        }
    }
    return true
}

func findValidGeoFencingPaths(paths []snet.Path, mode string, countries []string) []int {
    var validIndices []int

    for i, path := range paths {
        metadata := path.Metadata()
        if metadata == nil {
            continue
        }

        if isPathValid(metadata.Geo, mode, countries) {
            validIndices = append(validIndices, i)
        }
    }

    return validIndices
}

func findShortestOrderedPath(paths []snet.Path) snet.Path {
    bestIndex := -1
    bestLength := math.MaxInt
    var bestInterfaceIDs []common.IFIDType

    for i, path := range paths {
        metadata := path.Metadata()
        if metadata == nil {
            continue
        }

        interfaces := metadata.Interfaces
        pathLength := len(interfaces)

        interfaceIDs := make([]common.IFIDType, 0, pathLength)
        for _, iface := range interfaces {
            interfaceIDs = append(interfaceIDs, iface.ID)
        }

        if pathLength < bestLength ||
				(pathLength == bestLength && (bestIndex == -1 || compareInterfaceIDs(interfaceIDs, bestInterfaceIDs))) {
            bestIndex = i
            bestLength = pathLength
            bestInterfaceIDs = interfaceIDs
        }
    }
		if bestIndex == -1 {
        return nil
    }

    return paths[bestIndex]
}

func pathSupportsEPIC(path snet.Path) bool {
    if path == nil {
        return false
    }

    metadata := path.Metadata()
    if metadata == nil {
        return false
    }

    return metadata.EpicAuths.SupportsEpic()
}

func findBestEPICPath(paths []snet.Path) snet.Path {
    var candidatePaths []snet.Path

    for _, path := range paths {
        if pathSupportsEPIC(path) {
            candidatePaths = append(candidatePaths, path)
        }
    }

    // If no paths support EPIC, consider all paths
    if len(candidatePaths) == 0 {
        candidatePaths = paths
    }

    return findShortestOrderedPath(candidatePaths)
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
	
	targetPathIdx := findLowestCarbonIntensityPath(paths)
	targetPath := paths[targetPathIdx]

	verifierConn, err := connectToVerifier(ctx, scionDaemon, targetPath)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return err 
	}	
	defer verifierConn.Close()
	
	msg01 := lib.Test{
		ID:      lib.MinimizeCarbonIntensity,
		Payload: nil,
	}

	sendMessage(verifierConn, msg01)
	res := receiveMessage(verifierConn)
	
	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 10 failed: %s", res.State)
	}

	log.Info("Test 10 passed")
	return nil
}

func Test11() error {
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
	
	// Sending packet via random path to get max latency bound in milliseconds
	targetPath := paths[0]

	verifierConn, err := connectToVerifier(ctx, scionDaemon, targetPath)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return err 
	}	

	var msg lib.Test
	var res lib.TestResult

	msg = lib.Test{
			ID:      lib.MaximizeBandwidthWithBoundedLatency,
			Payload: nil,
	}

	sendMessage(verifierConn, msg)
	res = receiveMessage(verifierConn)
	verifierConn.Close()

	var latencyBound int 
		switch v := res.Payload.(type) {
		case int:
				latencyBound = v
		case int64:
				latencyBound = int(v)
		case float64:
				latencyBound = int(v)		
		default:
				return fmt.Errorf("unexpected payload type: %T", res.Payload)
	}
	log.Info("Latency bound received", "latencyBound", latencyBound)

	targetPathIdx := findBestLatencyBandwidthPath(paths, latencyBound)
	targetPath = paths[targetPathIdx]

	verifierConn, err = connectToVerifier(ctx, scionDaemon, targetPath)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return err 
	}	
	defer verifierConn.Close()
	
	msg = lib.Test{
		ID:      lib.MaximizeBandwidthWithBoundedLatency,
		Payload: nil,
	}

	sendMessage(verifierConn, msg)
	res = receiveMessage(verifierConn)
	
	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 11 failed: %s", res.State)
	}

	log.Info("Test 11 passed")

	return nil
}

func Test12() error {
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
	
	// Sending packet via random path to get rule
	targetPath := paths[0]

	verifierConn, err := connectToVerifier(ctx, scionDaemon, targetPath)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return err 
	}	

	var msg lib.Test
	var res lib.TestResult

	msg = lib.Test{
			ID:      lib.GeofencingTest,
			Payload: nil,
	}

	sendMessage(verifierConn, msg)
	res = receiveMessage(verifierConn)
	verifierConn.Close()

	payloadBytes, err := json.Marshal(res.Payload)
	if err != nil {
			return err
	}

	var rule GeoFencingRule
	err = json.Unmarshal(payloadBytes, &rule)
	if err != nil {
			return err
	}

	countries := rule.Countries
	mode := rule.Mode

	targetPathIdxs := findValidGeoFencingPaths(paths, mode, countries)
	// all indices are valid, selecting first
	targetPath = paths[targetPathIdxs[0]]

	verifierConn, err = connectToVerifier(ctx, scionDaemon, targetPath)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return err 
	}	
	defer verifierConn.Close()
	
	msg = lib.Test{
		ID:      lib.GeofencingTest,
		Payload: nil,
	}

	sendMessage(verifierConn, msg)
	res = receiveMessage(verifierConn)
	
	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 11 failed: %s", res.State)
	}

	log.Info("Test 12 passed")
	return nil
}

func Test20() error {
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
	
	var verifierConnection *snet.Conn
	targetPath := findBestEPICPath(paths)

	if targetPath.Metadata().EpicAuths.SupportsEpic(){
		scionPath := targetPath.Dataplane().(snetpath.SCION)
		epicAuths := targetPath.Metadata().EpicAuths

		epicDataplane, err := snetpath.NewEPICDataplanePath(scionPath, epicAuths)	
		if err!=nil{
			log.Error("Error while creating epic dataplane", err)
			return err
		}

		// since we are changing the path to an epicDataplane path we have to recreate the 
		// address needed for the verifier connection. There we also need to readd the nexthop
		nextHop := targetPath.UnderlayNextHop()
		if nextHop == nil {
			log.Error("No next hop found")
			return fmt.Errorf("No next hop found")
		}

		remoteEPIC := snet.UDPAddr{
			IA:   remote.IA,
			Host: remote.Host,
			Path: epicDataplane,
			NextHop: nextHop,
		}

		socketFactory := &snet.SCIONNetwork{Topology: scionDaemon}
		listenAddr := net.UDPAddr{
			IP: net.ParseIP(local),
			Port: 31000,
		}
		
		verifierConnection, err = socketFactory.Dial(ctx, "udp", &listenAddr, &remoteEPIC)
		if err != nil {
			log.Error("Error while connecting to verifier", "err", err)
			return err
		}
	} else {
		verifierConnection, err = connectToVerifier(ctx, scionDaemon, targetPath)
		if err != nil {
			log.Error("Error while connecting to verifier", "err", err)
			return err
		}
	}

	msg := lib.Test{
		ID: lib.EpicHiddenPathTest, 
		Payload: nil,
	}

	sendMessage(verifierConnection, msg)
	res := receiveMessage(verifierConnection)

	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 20 failed: %s", res.State)
	}

	log.Info("Test 20 passed")
	
	verifierConnection.Close()

	return nil
}

// function `Choose` from project-scion/scion/private/app/path/path.go
// heavily influenced this fucntion
func fabridConnect(ctx context.Context, scionDaemon daemon.Connector, paths []snet.Path, query string) (*snet.Conn, bool, error) {
	var fabridQuery fabridquery.Expressions
	var policyFulfilled bool

	fabridQuery, err := fabridquery.ParseFabridQuery(query)
	log.Info("fabridConnection:", "fabridQuery", fabridQuery)
	if err != nil {
		log.Error("Error while parsing fabrid query", "err", err)
		return nil, false, err
	}

	localIA, err := scionDaemon.LocalIA(ctx)
	if err != nil {
		log.Error("Error while extracting localIA", "err", err)
		return nil, false, err
	}

	fabridConfig := scionpath.FabridConfig{
		LocalIA: localIA,
		LocalAddr: local,
		DestinationIA: remote.IA,
		DestinationAddr: remote.Host.IP.String(),
	}

	validFabridPaths := make([]snet.Path, 0, len(paths))

	for _, p := range paths {
		scionPath, isSCIONPath := p.Dataplane().(snetpath.SCION)
		if !isSCIONPath {
			continue
		}
		hopInterfaces := p.Metadata().Hops()
		ml := fabridquery.MatchList{
			SelectedPolicies: make([]*fabridquery.Policy, len(hopInterfaces)),
		}
		_, pols := fabridQuery.Evaluate(hopInterfaces, &ml)

		if !pols.Accepted() {
			continue
		}

		fabridPath, err := snetpath.NewFABRIDDataplanePath(
			scionPath, p.Metadata().Hops(),pols.Policies(), &fabridConfig, scionDaemon.FabridKeys,
		)
		if err != nil {
			log.Error("creating fabrid path from scion path", "err", err)
			return nil, false, err 
		}

		resPath := snetpath.Path{
			Src: p.Source(), 
			Dst: p.Destination(),
			DataplanePath: fabridPath, 
			NextHop: p.UnderlayNextHop(), 
			Meta: *p.Metadata(),
		}

		validFabridPaths = append(validFabridPaths, resPath)
		policyFulfilled = true
		log.Info("fabridConnection: ", "policiesAccepted", pols.Accepted(), "policies", pols.Policies())
	}

	if len(validFabridPaths) == 0 {
		fabridQuery, err = fabridquery.ParseFabridQuery("0-0#0,0@0")
		if err != nil {
			log.Error("Error while parsing fabrid query", "err", err)
			return nil, false, err 
		}

		targetPath:= paths[0]
		scionPath, _ := targetPath.Dataplane().(snetpath.SCION)
		hopInterfaces := targetPath.Metadata().Hops()
		ml := fabridquery.MatchList{
			SelectedPolicies: make([]*fabridquery.Policy, len(hopInterfaces)),
		}

		_, pols:= fabridQuery.Evaluate(hopInterfaces, &ml)
		
		fabridPath, err := snetpath.NewFABRIDDataplanePath(
			scionPath, targetPath.Metadata().Hops(),
			pols.Policies(), &fabridConfig, scionDaemon.FabridKeys)
		if err != nil {
			log.Error("creating fabrid path from scion path", "err", err)
			return nil, false, err 
		}

		resPath := snetpath.Path{
			Src: targetPath.Source(), 
			Dst: targetPath.Destination(),
			DataplanePath: fabridPath, 
			NextHop: targetPath.UnderlayNextHop(), 
			Meta: *targetPath.Metadata(),
		}

		validFabridPaths = append(validFabridPaths, resPath)
		policyFulfilled = false
	}
	
	log.Info("fabridConnect:", "policyFulfilled", policyFulfilled)
	targetPath := findShortestOrderedPath(validFabridPaths)

	farbidDataplane := targetPath.Dataplane()
	nextHop := targetPath.UnderlayNextHop()
	if nextHop == nil {
		log.Error("No next hop found")
		return nil, false, fmt.Errorf("no next hop found") 
	}

	remoteFarbid := snet.UDPAddr{
		IA:   remote.IA,
		Host: remote.Host,
		Path: farbidDataplane,
		NextHop: nextHop,
	}

	socketFactory := &snet.SCIONNetwork{Topology: scionDaemon}
	listenAddr := net.UDPAddr{
		IP: net.ParseIP(local),
		Port: 31000,
	}
		
	verifierConnection, err := socketFactory.Dial(ctx, "udp", &listenAddr, &remoteFarbid)
	if err != nil {
		log.Error("Error while connecting to verifier", "err", err)
		return nil, false, err
	}

	return verifierConnection, policyFulfilled, nil
}

func Test30() error {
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

	query := "0-0#0,0@0"
	verifierConnection, _, err := fabridConnect(ctx, scionDaemon, paths, query)
	if err != nil {
		log.Error("Error while finding fabrid connection to verifier", "err", err)
		return err
	}

	msg := lib.Test{
		ID: lib.FabridConnectivityTest, 
		Payload: nil,
	}

	sendMessage(verifierConnection, msg)
	res := receiveMessage(verifierConnection)

	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 30 failed: %s", res.State)
	}

	log.Info("Test 30 passed")
	
	verifierConnection.Close()

	return nil
}

func Test31() error {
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

	query := "0-0#0,0@L1000 + 0-0#0,0@L1001 + 0-0#0,0@REJECT"
	verifierConnection, policyFulfilled ,err := fabridConnect(ctx, scionDaemon, paths, query)
	if err != nil {
		log.Error("Error while finding fabrid connection to verifier", "err", err)
		return err
	}
	defer verifierConnection.Close()
	

	msg := lib.Test{
		ID: lib.FabridPolicy1Test, 
		Payload: policyFulfilled,
	}
	
	sendMessage(verifierConnection, msg)
	res := receiveMessage(verifierConnection)
	
	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 31 failed: %s", res.State)
	}
	
	log.Info("Test 31 passed")
	return nil
}

func Test32() error {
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

	query := "1-0#0,0@L1000 + 2-0#0,0@L1001 + 2-0#0,0@L1002 + 0-0#0,0@REJECT"
	verifierConnection, policyFulfilled ,err := fabridConnect(ctx, scionDaemon, paths, query)
	if err != nil {
		log.Error("Error while finding fabrid connection to verifier", "err", err)
		return err
	}
	defer verifierConnection.Close()
	

	msg := lib.Test{
		ID: lib.FabridPolicy2Test, 
		Payload: policyFulfilled,
	}
	
	sendMessage(verifierConnection, msg)
	res := receiveMessage(verifierConnection)
	
	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 32 failed: %s", res.State)
	}
	
	log.Info("Test 32 passed")
	return nil
}

func colonsToUnderscores(input string) string {
	return strings.ReplaceAll(input, ":", "_")
}


func Test33() error {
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

	localIA, err := scionDaemon.LocalIA(ctx)
	if err != nil {
		log.Error("Failed to extract localIa from scion daemon", "err", err)
		return err
	}

	log.Info("test 33:", "localIA", localIA, "remote.IA", remote.IA)

	localPolicy := colonsToUnderscores(fmt.Sprintf("%s#0,0@0", localIA))
	remoteIA := colonsToUnderscores(fmt.Sprintf("%s", remote.IA))
	remotePolicy := fmt.Sprintf("%s#0,0@L2000 + %s#0,0@REJECT", remoteIA, remoteIA)

	query := fmt.Sprintf("%s + %s + 0-0#0,0@L2000 + 0-0#0,0@L1001 + 0-0#0,0@REJECT", localPolicy, remotePolicy)
	log.Info("test33:", "query", query)
	verifierConnection, policyFulfilled ,err := fabridConnect(ctx, scionDaemon, paths, query)
	if err != nil {
		log.Error("Error while finding fabrid connection to verifier", "err", err)
		return err
	}
	defer verifierConnection.Close()
	

	msg := lib.Test{
		ID: lib.FabridPolicy2Test, 
		Payload: policyFulfilled,
	}
	
	sendMessage(verifierConnection, msg)
	res := receiveMessage(verifierConnection)
	
	if res.State != lib.TestPassed {
		return fmt.Errorf("Test 33 failed: %s", res.State)
	}
	
	log.Info("Test 33 passed")
	return nil
}

// Visits all hops in the order they are stored in the header,
// collecting ingress and egress of each hop
func interfacesAsVisited(decoded slpathscion.Decoded) ([]int, error) {
	interfaces := []int{}
	hopIndex := 0  // position in decoded.HopFields
	infoIndex := 0 // position in decoded.InfoFields

	// SegLen[i] = number of hopfields that belong to segment i.
	for _, segLenRaw := range decoded.PathMeta.SegLen {
		segLen := int(segLenRaw)
		if segLen == 0 {
			continue
		}

		
		consDir := decoded.InfoFields[infoIndex].ConsDir

		for k := 0; k < segLen; k++ {
			hop := decoded.HopFields[hopIndex]

			// If a hopfield corresponds to an info field which is not in 
			// Construction Direction, ingress and egress for that hopfield are reversed.
			var ingress, egress int
			if consDir {
				ingress = int(hop.ConsIngress)
				egress = int(hop.ConsEgress)
			} else {
				ingress = int(hop.ConsEgress)
				egress = int(hop.ConsIngress)
			}

			if ingress != 0 {
				interfaces = append(interfaces, ingress)
			}
			if egress != 0 {
				interfaces = append(interfaces, egress)
			}
			hopIndex++
		}
		infoIndex++
	}

	return interfaces, nil
}

func matchesReversed(pathInterfaces []snet.PathInterface, packetInterfaces []int) bool {
	if len(pathInterfaces) != len(packetInterfaces) {
		return false
	}
	last := len(pathInterfaces) - 1
	for i := 0; i < len(packetInterfaces); i++ {
		if int(pathInterfaces[last-i].ID) != packetInterfaces[i] {
			return false
		}
	}
	return true
}

func asNamesSorted(pathInterfaces []snet.PathInterface) []string {
	names := []string{}
	for i := len(pathInterfaces) - 1; i >= 0; i-- {
		name := pathInterfaces[i].IA.String()
		// only add AS if it differs from the last one
		if len(names) == 0 || names[len(names)-1] != name {
			names = append(names, name)
		}
	}
	return names
}

// Returns ordered list of ASes a packet from verifier traversed
//
// The hopfields contain only interface IDs. A path from daemon
// (client -> verifier) has same interfaces as verifier's packet
// (verifier -> client) but in reverse. 
// The matching daemon's path metadata tells which AS each interface
// belongs to
func findASPath(paths []snet.Path, packetPath slpathscion.Decoded) ([]string, error) {
	packetInterfaces, err := interfacesAsVisited(packetPath)
	if err != nil {
		return nil, err
	}

	// Find daemon path which is reverse of packet route
	// and turn interfaces into the AS list we want
	for _, candidate := range paths {
		metadata := candidate.Metadata()
		if metadata == nil {
			continue
		}
		if matchesReversed(metadata.Interfaces, packetInterfaces) {
			return asNamesSorted(metadata.Interfaces), nil
		}
	}

	return nil, fmt.Errorf("could not match verifier reply hop fields to a retrieved path")
}

func read40Response(packetConn snet.PacketConn) (lib.TestResult, slpathscion.Decoded, error) {
	packet := new(snet.Packet)
	readHost := new(net.UDPAddr)
	
	err := packetConn.ReadFrom(packet, readHost)
	if err != nil {
		return lib.TestResult{}, slpathscion.Decoded{}, err
	}

	udpPayload, ok := packet.Payload.(snet.UDPPayload)
	if !ok {
		return lib.TestResult{}, slpathscion.Decoded{}, fmt.Errorf("unexpected payload type")
	}

	var result lib.TestResult
	err = json.Unmarshal(udpPayload.Payload, &result)
	if err != nil {
		return lib.TestResult{}, slpathscion.Decoded{}, err
	}

	rawPath, ok := packet.Path.(snet.RawPath)
	if !ok {
		err = fmt.Errorf("unexpected path type")
		return lib.TestResult{}, slpathscion.Decoded{}, err
	}
	var decodedPath slpathscion.Decoded
	err = decodedPath.DecodeFromBytes(rawPath.Raw)
	if err != nil {
		return lib.TestResult{}, slpathscion.Decoded{}, err
	}

	return result, decodedPath, nil
}

func Test40() error {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Second*1000))
	defer cancel()

	daemonAddress := fmt.Sprintf("[%s]:%d", local, daemonPort)
	scionDaemon, err := daemon.NewService(daemonAddress).Connect(ctx)
	if err != nil {
		log.Error("Error while connecting to SCION daemon", "err", err)
		return err
	}
	defer scionDaemon.Close()

	paths, err := retrievePaths(scionDaemon, remote.IA, ctx)
	if err != nil {
		log.Error("Error retrieving paths", "err", err)
		return err
	}

	targetPath := paths[0]

	remoteAddr := remote
	remoteAddr.Path = targetPath.Dataplane()
	remoteAddr.NextHop = targetPath.UnderlayNextHop()
	if remoteAddr.NextHop == nil {
		return fmt.Errorf("no next hop found")
	}

	listenAddr := net.UDPAddr{
		IP:   net.ParseIP(local),
		Port: 31000,
	}

	network := &snet.SCIONNetwork{Topology: scionDaemon}
	packetConn, err := network.OpenRaw(ctx, &listenAddr)
	if err != nil {
		log.Error("Error while opening raw SCION connection", "err", err)
		return err
	}
	defer packetConn.Close()

	localIA, err := scionDaemon.LocalIA(ctx)
	if err != nil {
		return err
	}
	localHost, err := addr.ParseHost(local)
	if err != nil {
		return err
	}
	remoteHost, err := addr.ParseHost(remoteAddr.Host.IP.String())
	if err != nil {
		return err
	}
	source := snet.SCIONAddress{
		IA:   localIA,
		Host: localHost,
	}
	destination := snet.SCIONAddress{
		IA:   remoteAddr.IA,
		Host: remoteHost,
	}

	msg := lib.Test{
		ID: lib.ASFinderTest,
		Payload: nil,
	}

	bytesMsg, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	packet := &snet.Packet{
		PacketInfo: snet.PacketInfo{
			Destination: destination,
			Source:      source,
			Path:        targetPath.Dataplane(),
			Payload: snet.UDPPayload{
				SrcPort: uint16(listenAddr.Port),
				DstPort: uint16(remoteAddr.Host.Port),
				Payload: bytesMsg,
			},
		},
	}

	err = packetConn.WriteTo(packet, remoteAddr.NextHop)
	if err != nil {
		return err
	}

	for {
		// 1. Consume messages
		// 2. Check if test passed
		// 3. Resend message with payload being the asPath
		result, responsePath, err := read40Response(packetConn)
		if err != nil {
			return err
		}

		if result.State == lib.TestPassed {
			log.Info("Test 40 passed")
			return nil
		}
		if result.State != lib.TestRunning {
			return fmt.Errorf("Test 40 failed")
		}

		asPath, err := findASPath(paths, responsePath)
		if err != nil {
			return err
		}
		log.Info("AS path found", "path", asPath)


		msg = lib.Test{
			ID: lib.ASFinderTest,
			Payload: asPath,
		}

		bytesMsg, err := json.Marshal(msg)
		if err != nil {
			return err
		}

		packet := &snet.Packet{
			PacketInfo: snet.PacketInfo{
				Destination: destination,
				Source:      source,
				Path:        targetPath.Dataplane(),
				Payload: snet.UDPPayload{
					SrcPort: uint16(listenAddr.Port),
					DstPort: uint16(remoteAddr.Host.Port),
					Payload: bytesMsg,
				},
			},
		}

		err = packetConn.WriteTo(packet, remoteAddr.NextHop)
		if err != nil {
			return err
		}
	}
}

func Test50() error {
	// TODO
	return nil
}
