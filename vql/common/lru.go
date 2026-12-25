package common

import (
	"context"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/velociraptor/third_party/cache"
	vql_subsystem "www.velocidex.com/golang/velociraptor/vql"
	vfilter "www.velocidex.com/golang/vfilter"
	"www.velocidex.com/golang/vfilter/arg_parser"
	"www.velocidex.com/golang/vfilter/types"
)

type LRUCache struct {
	lru *cache.LRUCache
}

// Setter protocol allows VQL set() to be used
func (self *LRUCache) Set(key string, value interface{}) {
	self.lru.Set(key, value)
}

func (self *LRUCache) Len() int {
	return int(self.lru.Length())
}

// Items are ordered from the most to the least recently used.
func (self *LRUCache) Dump() *ordereddict.Dict {
	res := ordereddict.NewDict()
	for _, item := range self.lru.Items() {
		res.Set(item.Key, item.Value)
	}
	return res
}

type LRUFunctionArgs struct {
	Size int64 `vfilter:"optional,field=size,doc=Size of the LRU (default 1000)"`
}

type LRUFunction struct{}

// Associative protocol allows get to be used as well as "." operator.
func (self LRUFunction) Applicable(a vfilter.Any, b vfilter.Any) bool {
	_, a_ok := a.(*LRUCache)
	if !a_ok {
		return false
	}

	_, b_ok := b.(string)
	return b_ok
}

func (self LRUFunction) Associative(
	scope vfilter.Scope, a vfilter.Any, b vfilter.Any) (
	vfilter.Any, bool) {

	cache, a_ok := a.(*LRUCache)
	if !a_ok {
		return vfilter.Null{}, false
	}

	key, b_ok := b.(string)
	if !b_ok {
		return vfilter.Null{}, false
	}

	// Support accessing some cache methods.
	switch b {
	case "@Dump":
		return cache.Dump(), true
	case "@Len":
		return cache.Len(), true
	case "@Metrics":
		return cache.lru.Stats(), true
	}

	res, pres := cache.lru.Get(key)
	if pres {
		return res, true
	}

	return vfilter.Null{}, false
}

func (self LRUFunction) GetMembers(
	scope vfilter.Scope, a vfilter.Any) []string {
	return nil
}

func (self LRUFunction) Info(scope vfilter.Scope, type_map *vfilter.TypeMap) *vfilter.FunctionInfo {
	return &vfilter.FunctionInfo{
		Name:     "lru",
		Doc:      "Creates an LRU object",
		ArgType:  type_map.AddType(scope, &LRUFunctionArgs{}),
		Metadata: vql_subsystem.VQLMetadata().Build(),
	}
}

func (self LRUFunction) Call(ctx context.Context, scope vfilter.Scope,
	args *ordereddict.Dict) vfilter.Any {

	arg := &LRUFunctionArgs{}
	err := arg_parser.ExtractArgsWithContext(ctx, scope, args, arg)
	if err != nil {
		scope.Log("lru: %s", err.Error())
		return vfilter.Null{}
	}

	if arg.Size <= 0 {
		arg.Size = 1000
	}

	return &LRUCache{
		lru: cache.NewLRUCache(arg.Size),
	}
}

type _LRUBoolProtocol struct{}

func (self _LRUBoolProtocol) Applicable(a types.Any) bool {
	_, a_ok := a.(*LRUCache)
	return a_ok
}

func (self _LRUBoolProtocol) Bool(ctx context.Context, scope types.Scope,
	a types.Any) bool {
	lru, a_ok := a.(*LRUCache)
	if !a_ok {
		return false
	}

	return lru.Len() > 0
}

func init() {
	vql_subsystem.RegisterFunction(&LRUFunction{})
	vql_subsystem.RegisterProtocol(&LRUFunction{})
	vql_subsystem.RegisterProtocol(&_LRUBoolProtocol{})
}
