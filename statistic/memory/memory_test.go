package memory

import (
	"context"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
)

func TestMemoryAuth(t *testing.T) {
	cfg := &Config{
		Passwords: nil,
	}
	ctx := config.WithConfig(context.Background(), Name, cfg)
	auth, err := NewAuthenticator(ctx)
	common.Must(err)
	auth.AddUser("user1")
	valid, user := auth.AuthUser("user1")
	if !valid {
		t.Fatal("add, auth")
	}
	if user.Hash() != "user1" {
		t.Fatal("Hash")
	}
	user.AddTraffic(100, 200)
	sent, recv := user.GetTraffic()
	if sent != 100 || recv != 200 {
		t.Fatal("traffic")
	}
	sent, recv = user.ResetTraffic()
	if sent != 100 || recv != 200 {
		t.Fatal("ResetTraffic")
	}
	sent, recv = user.GetTraffic()
	if sent != 0 || recv != 0 {
		t.Fatal("ResetTraffic")
	}

	user.AddIP("1234")
	user.AddIP("5678")
	if user.GetIP() != 0 {
		t.Fatal("GetIP")
	}

	user.SetIPLimit(2)
	user.AddIP("1234")
	user.AddIP("5678")
	user.DelIP("1234")
	if user.GetIP() != 1 {
		t.Fatal("DelIP")
	}
	user.DelIP("5678")

	user.SetIPLimit(2)
	if !user.AddIP("1") || !user.AddIP("2") {
		t.Fatal("AddIP")
	}
	if user.AddIP("3") {
		t.Fatal("AddIP")
	}
	if !user.AddIP("2") {
		t.Fatal("AddIP")
	}

	user.SetTraffic(1234, 4321)
	if a, b := user.GetTraffic(); a != 1234 || b != 4321 {
		t.Fatal("SetTraffic")
	}

	user.ResetTraffic()
	go func() {
		for {
			k := 100
			time.Sleep(time.Second / time.Duration(k))
			user.AddTraffic(2000/k, 1000/k)
		}
	}()
	time.Sleep(time.Second * 4)
	if sent, recv := user.GetSpeed(); sent > 3000 || sent < 1000 || recv > 1500 || recv < 500 {
		t.Error("GetSpeed", sent, recv)
	} else {
		t.Log("GetSpeed", sent, recv)
	}

	user.SetSpeedLimit(30, 20)
	time.Sleep(time.Second * 4)
	if sent, recv := user.GetSpeed(); sent > 60 || recv > 40 {
		t.Error("SetSpeedLimit", sent, recv)
	} else {
		t.Log("SetSpeedLimit", sent, recv)
	}

	user.SetSpeedLimit(0, 0)
	time.Sleep(time.Second * 4)
	if sent, recv := user.GetSpeed(); sent < 30 || recv < 20 {
		t.Error("SetSpeedLimit", sent, recv)
	} else {
		t.Log("SetSpeedLimit", sent, recv)
	}

	auth.AddUser("user2")
	valid, _ = auth.AuthUser("user2")
	if !valid {
		t.Fatal()
	}
	auth.DelUser("user2")
	valid, _ = auth.AuthUser("user2")
	if valid {
		t.Fatal()
	}
	auth.AddUser("user3")
	users := auth.ListUsers()
	if len(users) != 2 {
		t.Fatal()
	}
	user.Close()
	auth.Close()
}

// TestAddTrafficNoLimiterConcurrent verifies the lock-free fast path: with no
// speed limit configured, concurrent AddTraffic calls must accumulate exactly
// (no lost updates) and never block each other.
func TestAddTrafficNoLimiterConcurrent(t *testing.T) {
	cfg := &Config{
		Passwords: nil,
	}
	ctx := config.WithConfig(context.Background(), Name, cfg)
	auth, err := NewAuthenticator(ctx)
	common.Must(err)
	common.Must(auth.AddUser("concurrent"))
	valid, user := auth.AuthUser("concurrent")
	if !valid {
		t.Fatal("add, auth")
	}

	const goroutines = 8
	const iters = 500
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < iters; j++ {
				user.AddTraffic(3, 5)
			}
		}()
	}
	close(start)
	wg.Wait()

	sent, recv := user.GetTraffic()
	if sent != 3*goroutines*iters || recv != 5*goroutines*iters {
		t.Fatalf("lost updates in lock-free path: sent=%d recv=%d, want %d/%d",
			sent, recv, 3*goroutines*iters, 5*goroutines*iters)
	}
}

// TestAddTrafficSpeedLimit verifies the limiter semantics are unchanged once a
// speed limit is set: the token burst is consumed instantly, further traffic
// is throttled by WaitN, and removing the limit restores the unthrottled path.
func TestAddTrafficSpeedLimit(t *testing.T) {
	cfg := &Config{
		Passwords: nil,
	}
	ctx := config.WithConfig(context.Background(), Name, cfg)
	auth, err := NewAuthenticator(ctx)
	common.Must(err)
	common.Must(auth.AddUser("limited"))
	valid, user := auth.AuthUser("limited")
	if !valid {
		t.Fatal("add, auth")
	}

	// unconstrained while no limit is configured: a big chunk goes through at once
	start := time.Now()
	user.AddTraffic(1<<20, 1<<20)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("unlimited user throttled: %v", elapsed)
	}

	// limit 50 B/s, burst 100 B
	user.SetSpeedLimit(50, 50)

	// the initial burst is granted immediately
	start = time.Now()
	user.AddTraffic(100, 100)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("burst not granted immediately: %v", elapsed)
	}

	// the burst is exhausted: another 50 B must wait for the 50 B/s refill
	user.AddTraffic(50, 50)
	if elapsed := time.Since(start); elapsed < 400*time.Millisecond {
		t.Fatalf("speed limit not enforced: refilled in %v", elapsed)
	} else {
		t.Log("throttled for", elapsed)
	}

	// removing the limit restores the fast path
	user.SetSpeedLimit(0, 0)
	start = time.Now()
	user.AddTraffic(1<<20, 1<<20)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("limit removal not effective: %v", elapsed)
	}

	if send, recv := user.GetSpeedLimit(); send != 0 || recv != 0 {
		t.Fatalf("GetSpeedLimit after removal: %d/%d", send, recv)
	}
}

// TestIPRefcount verifies per-IP reference counting: N concurrent connections
// from the same IP occupy exactly one quota slot until all of them close.
func TestIPRefcount(t *testing.T) {
	cfg := &Config{Passwords: nil}
	ctx := config.WithConfig(context.Background(), Name, cfg)
	auth, err := NewAuthenticator(ctx)
	common.Must(err)
	common.Must(auth.AddUser("u"))
	_, user := auth.AuthUser("u")
	user.SetIPLimit(2)

	if !user.AddIP("1.1.1.1") || !user.AddIP("1.1.1.1") || !user.AddIP("1.1.1.1") {
		t.Fatal("same-ip repeated AddIP must succeed via refcount")
	}
	if user.GetIP() != 1 {
		t.Fatalf("same-ip connections must occupy 1 slot, got %d", user.GetIP())
	}

	// one of three connections closes: slot stays occupied
	user.DelIP("1.1.1.1")
	if user.GetIP() != 1 {
		t.Fatalf("slot released too early: got %d", user.GetIP())
	}
	// a different IP can still be added (quota 2, one slot used)
	if !user.AddIP("2.2.2.2") {
		t.Fatal("second distinct ip must be admitted")
	}
	// third distinct IP is rejected (quota 2 exhausted)
	if user.AddIP("3.3.3.3") {
		t.Fatal("quota exhausted: third ip must be rejected")
	}
	// remaining connections of 1.1.1.1 close one by one
	user.DelIP("1.1.1.1")
	if user.GetIP() != 1 {
		t.Fatalf("slot released too early: got %d", user.GetIP())
	}
	user.DelIP("1.1.1.1")
	if user.GetIP() != 1 {
		t.Fatalf("slot must be held until last ref closes, got %d", user.GetIP())
	}
	// last reference closes: slot freed
	user.DelIP("1.1.1.1")
	if user.GetIP() != 1 { // 2.2.2.2 still alive
		t.Fatalf("unexpected slot count: got %d, want 1", user.GetIP())
	}
	user.DelIP("2.2.2.2")
	if user.GetIP() != 0 {
		t.Fatalf("all ips closed, got %d, want 0", user.GetIP())
	}
	// quota freed: admission works again
	if !user.AddIP("3.3.3.3") {
		t.Fatal("admission must recover after slots freed")
	}
}

// TestIPConcurrentAddDel hammers AddIP/DelIP concurrently under -race: the
// final slot count must be exact (no lost updates, no leaked slots).
func TestIPConcurrentAddDel(t *testing.T) {
	cfg := &Config{Passwords: nil}
	ctx := config.WithConfig(context.Background(), Name, cfg)
	auth, err := NewAuthenticator(ctx)
	common.Must(err)
	common.Must(auth.AddUser("u"))
	_, user := auth.AuthUser("u")
	user.SetIPLimit(1000)

	const goroutines = 16
	const perG = 200
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for j := 0; j < perG; j++ {
				ip := "10.0." + strconv.Itoa(id%10) + "." + strconv.Itoa(j%20)
				for {
					if user.AddIP(ip) {
						break
					}
					// quota full: retry after releasing one slot
					user.DelIP(ip)
				}
				user.DelIP(ip)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if user.GetIP() != 0 {
		t.Fatalf("refcount leak: %d slots remain after all dels", user.GetIP())
	}
	if !user.AddIP("9.9.9.9") {
		t.Fatal("admission must recover after stress")
	}
}

func BenchmarkMemoryUsage(b *testing.B) {
	cfg := &Config{
		Passwords: nil,
	}
	ctx := config.WithConfig(context.Background(), Name, cfg)
	auth, err := NewAuthenticator(ctx)
	common.Must(err)

	m1 := runtime.MemStats{}
	m2 := runtime.MemStats{}
	runtime.ReadMemStats(&m1)
	for i := 0; i < b.N; i++ {
		common.Must(auth.AddUser(common.SHA224String("hash" + strconv.Itoa(i))))
	}
	runtime.ReadMemStats(&m2)

	b.ReportMetric(float64(m2.Alloc-m1.Alloc)/1024/1024, "MiB(Alloc)")
	b.ReportMetric(float64(m2.TotalAlloc-m1.TotalAlloc)/1024/1024, "MiB(TotalAlloc)")
}
