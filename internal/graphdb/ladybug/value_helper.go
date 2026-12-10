package ladybug

// #include "lbug.h"
// #include <stdlib.h>
// #include <string.h>
import "C"

import (
	"fmt"
	"reflect"
	"sort"
	"time"
	"unsafe"

	"math/big"

	"github.com/google/uuid"
	"github.com/shopspring/decimal"
)

// InternalID represents the internal ID of a node or relationship in Ladybug.
type InternalID struct {
	TableID uint64
	Offset  uint64
}

// Node represents a node retrieved from Ladybug.
// A node has an ID, a label, and properties.
type Node struct {
	ID         InternalID
	Label      string
	Properties map[string]any
}

// Relationship represents a relationship retrieved from Ladybug.
// A relationship has a source ID, a destination ID, a label, and properties.
type Relationship struct {
	ID            InternalID
	SourceID      InternalID
	DestinationID InternalID
	Label         string
	Properties    map[string]any
}

// RecursiveRelationship represents a recursive relationship retrieved from a
// path query in Ladybug. A recursive relationship has a list of nodes and a list
// of relationships.
type RecursiveRelationship struct {
	Nodes         []Node
	Relationships []Relationship
}

// MapItem represents a key-value pair in a map in Ladybug. It is used for both
// the query parameters and the query result.
type MapItem struct {
	Key   any
	Value any
}

// statusError reports a failed C API call, or nil on success.
func statusError(status C.lbug_state, what string) error {
	if status != C.LbugSuccess {
		return fmt.Errorf("failed to get %s with status: %d", what, status)
	}
	return nil
}

// childValue reads one sub-value through get (a lbug_*_get_* call that fills
// its out parameter), converts it, and destroys it. A failed call leaves out
// unset, so it is neither converted nor destroyed.
func childValue(what string, get func(out *C.lbug_value) C.lbug_state) (any, error) {
	var out C.lbug_value
	if err := statusError(get(&out), what); err != nil {
		return nil, err
	}
	defer C.lbug_value_destroy(&out)
	return ladybugValueToGoValue(out)
}

// internalIDValue is childValue for a sub-value that must be an internal ID.
func internalIDValue(what string, get func(out *C.lbug_value) C.lbug_state) (InternalID, error) {
	v, err := childValue(what, get)
	if err != nil {
		return InternalID{}, err
	}
	id, ok := v.(InternalID)
	if !ok {
		return InternalID{}, fmt.Errorf("%s: got %T, want InternalID", what, v)
	}
	return id, nil
}

// stringValue is childValue for a sub-value that must be a string.
func stringValue(what string, get func(out *C.lbug_value) C.lbug_state) (string, error) {
	v, err := childValue(what, get)
	if err != nil {
		return "", err
	}
	str, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%s: got %T, want string", what, v)
	}
	return str, nil
}

// ladybugProperties reads a node's or relationship's properties through the
// matching C accessors. A property that fails to read is reported and kept as
// whatever value it converted to.
func ladybugProperties(kind string,
	size func(out *C.uint64_t) C.lbug_state,
	name func(i C.uint64_t, out **C.char) C.lbug_state,
	value func(i C.uint64_t, out *C.lbug_value) C.lbug_state,
) (map[string]any, error) {
	properties := make(map[string]any)
	var propertySize C.uint64_t
	if err := statusError(size(&propertySize), kind+" property count"); err != nil {
		return properties, err
	}
	var errs []error
	for i := C.uint64_t(0); i < propertySize; i++ {
		var currentKey *C.char
		if err := statusError(name(i, &currentKey), kind+" property name"); err != nil {
			errs = append(errs, err)
			continue
		}
		key := C.GoString(currentKey)
		C.lbug_destroy_string(currentKey)
		v, err := childValue(kind+" property "+key, func(out *C.lbug_value) C.lbug_state { return value(i, out) })
		if err != nil {
			errs = append(errs, err)
		}
		properties[key] = v
	}
	if len(errs) > 0 {
		return properties, fmt.Errorf("failed to get values: %v", errs)
	}
	return properties, nil
}

// ladybugNodeValueToGoValue converts a ladybug_value representing a node to a Node
// struct in Go.
func ladybugNodeValueToGoValue(ladybugValue C.lbug_value) (Node, error) {
	node := Node{Properties: map[string]any{}}
	var err error
	if node.ID, err = internalIDValue("node id", func(out *C.lbug_value) C.lbug_state {
		return C.lbug_node_val_get_id_val(&ladybugValue, out)
	}); err != nil {
		return node, err
	}
	if node.Label, err = stringValue("node label", func(out *C.lbug_value) C.lbug_state {
		return C.lbug_node_val_get_label_val(&ladybugValue, out)
	}); err != nil {
		return node, err
	}
	node.Properties, err = ladybugProperties("node",
		func(out *C.uint64_t) C.lbug_state { return C.lbug_node_val_get_property_size(&ladybugValue, out) },
		func(i C.uint64_t, out **C.char) C.lbug_state {
			return C.lbug_node_val_get_property_name_at(&ladybugValue, i, out)
		},
		func(i C.uint64_t, out *C.lbug_value) C.lbug_state {
			return C.lbug_node_val_get_property_value_at(&ladybugValue, i, out)
		})
	return node, err
}

// ladybugRelValueToGoValue converts a ladybug_value representing a relationship to a
// Relationship struct in Go.
func ladybugRelValueToGoValue(ladybugValue C.lbug_value) (Relationship, error) {
	relation := Relationship{Properties: map[string]any{}}
	var err error
	if relation.ID, err = internalIDValue("rel id", func(out *C.lbug_value) C.lbug_state {
		return C.lbug_rel_val_get_id_val(&ladybugValue, out)
	}); err != nil {
		return relation, err
	}
	if relation.SourceID, err = internalIDValue("rel source id", func(out *C.lbug_value) C.lbug_state {
		return C.lbug_rel_val_get_src_id_val(&ladybugValue, out)
	}); err != nil {
		return relation, err
	}
	if relation.DestinationID, err = internalIDValue("rel destination id", func(out *C.lbug_value) C.lbug_state {
		return C.lbug_rel_val_get_dst_id_val(&ladybugValue, out)
	}); err != nil {
		return relation, err
	}
	if relation.Label, err = stringValue("rel label", func(out *C.lbug_value) C.lbug_state {
		return C.lbug_rel_val_get_label_val(&ladybugValue, out)
	}); err != nil {
		return relation, err
	}
	relation.Properties, err = ladybugProperties("rel",
		func(out *C.uint64_t) C.lbug_state { return C.lbug_rel_val_get_property_size(&ladybugValue, out) },
		func(i C.uint64_t, out **C.char) C.lbug_state {
			return C.lbug_rel_val_get_property_name_at(&ladybugValue, i, out)
		},
		func(i C.uint64_t, out *C.lbug_value) C.lbug_state {
			return C.lbug_rel_val_get_property_value_at(&ladybugValue, i, out)
		})
	return relation, err
}

// ladybugRecursiveRelValueToGoValue converts a ladybug_value representing a recursive
// relationship to a RecursiveRelationship struct in Go.
func ladybugRecursiveRelValueToGoValue(ladybugValue C.lbug_value) (RecursiveRelationship, error) {
	recursiveRel := RecursiveRelationship{}
	nodes, err := childValue("recursive rel nodes", func(out *C.lbug_value) C.lbug_state {
		return C.lbug_value_get_recursive_rel_node_list(&ladybugValue, out)
	})
	if err != nil {
		return recursiveRel, err
	}
	rels, err := childValue("recursive rel relationships", func(out *C.lbug_value) C.lbug_state {
		return C.lbug_value_get_recursive_rel_rel_list(&ladybugValue, out)
	})
	if err != nil {
		return recursiveRel, err
	}
	nodeList, ok := nodes.([]any)
	if !ok {
		return recursiveRel, fmt.Errorf("recursive rel nodes: got %T, want a list", nodes)
	}
	relList, ok := rels.([]any)
	if !ok {
		return recursiveRel, fmt.Errorf("recursive rel relationships: got %T, want a list", rels)
	}
	recursiveRel.Nodes = make([]Node, len(nodeList))
	for i, n := range nodeList {
		if recursiveRel.Nodes[i], ok = n.(Node); !ok {
			return recursiveRel, fmt.Errorf("recursive rel node %d: got %T, want Node", i, n)
		}
	}
	recursiveRel.Relationships = make([]Relationship, len(relList))
	for i, r := range relList {
		if recursiveRel.Relationships[i], ok = r.(Relationship); !ok {
			return recursiveRel, fmt.Errorf("recursive rel relationship %d: got %T, want Relationship", i, r)
		}
	}
	return recursiveRel, nil
}

// ladybugListValueToGoValue converts a ladybug_value representing a LIST or ARRAY to
// a slice of any in Go.
func ladybugListValueToGoValue(ladybugValue C.lbug_value) ([]any, error) {
	var listSize C.uint64_t
	cLogicalType := C.lbug_logical_type{}
	defer C.lbug_data_type_destroy(&cLogicalType)
	C.lbug_value_get_data_type(&ladybugValue, &cLogicalType)
	logicalTypeId := C.lbug_data_type_get_id(&cLogicalType)
	var status C.lbug_state
	if logicalTypeId == C.LBUG_ARRAY {
		status = C.lbug_data_type_get_num_elements_in_array(&cLogicalType, &listSize)
	} else {
		status = C.lbug_value_get_list_size(&ladybugValue, &listSize)
	}
	if err := statusError(status, "list size"); err != nil {
		return nil, err
	}
	list := make([]any, 0, int(listSize))
	var errs []error
	for i := C.uint64_t(0); i < listSize; i++ {
		value, err := childValue("list element", func(out *C.lbug_value) C.lbug_state {
			return C.lbug_value_get_list_element(&ladybugValue, i, out)
		})
		if err != nil {
			errs = append(errs, err)
		}
		list = append(list, value)
	}
	if len(errs) > 0 {
		return list, fmt.Errorf("failed to get values: %v", errs)
	}
	return list, nil
}

// ladybugStructValueToGoValue converts a ladybug_value representing a STRUCT to a
// map of string to any in Go.
func ladybugStructValueToGoValue(ladybugValue C.lbug_value) (map[string]any, error) {
	return ladybugProperties("struct",
		func(out *C.uint64_t) C.lbug_state { return C.lbug_value_get_struct_num_fields(&ladybugValue, out) },
		func(i C.uint64_t, out **C.char) C.lbug_state {
			return C.lbug_value_get_struct_field_name(&ladybugValue, i, out)
		},
		func(i C.uint64_t, out *C.lbug_value) C.lbug_state {
			return C.lbug_value_get_struct_field_value(&ladybugValue, i, out)
		})
}

// ladybugMapValueToGoValue converts a ladybug_value representing a MAP to a
// slice of MapItem in Go.
func ladybugMapValueToGoValue(ladybugValue C.lbug_value) ([]MapItem, error) {
	var mapSize C.uint64_t
	if err := statusError(C.lbug_value_get_map_size(&ladybugValue, &mapSize), "map size"); err != nil {
		return nil, err
	}
	mapItems := make([]MapItem, 0, int(mapSize))
	var errs []error
	for i := C.uint64_t(0); i < mapSize; i++ {
		key, err := childValue("map key", func(out *C.lbug_value) C.lbug_state {
			return C.lbug_value_get_map_key(&ladybugValue, i, out)
		})
		if err != nil {
			errs = append(errs, err)
		}
		value, err := childValue("map value", func(out *C.lbug_value) C.lbug_state {
			return C.lbug_value_get_map_value(&ladybugValue, i, out)
		})
		if err != nil {
			errs = append(errs, err)
		}
		mapItems = append(mapItems, MapItem{Key: key, Value: value})
	}
	if len(errs) > 0 {
		return mapItems, fmt.Errorf("failed to get values: %v", errs)
	}
	return mapItems, nil
}

// ladybugValueToGoValue converts a ladybug_value to a corresponding Go value.
func ladybugValueToGoValue(ladybugValue C.lbug_value) (any, error) {
	if C.lbug_value_is_null(&ladybugValue) {
		return nil, nil
	}
	var logicalType C.lbug_logical_type
	defer C.lbug_data_type_destroy(&logicalType)
	C.lbug_value_get_data_type(&ladybugValue, &logicalType)
	logicalTypeId := C.lbug_data_type_get_id(&logicalType)
	switch logicalTypeId {
	case C.LBUG_BOOL:
		var value C.bool
		status := C.lbug_value_get_bool(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get bool value with status: %d", status)
		}
		return bool(value), nil
	case C.LBUG_INT64, C.LBUG_SERIAL:
		var value C.int64_t
		status := C.lbug_value_get_int64(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get int64 value with status: %d", status)
		}
		return int64(value), nil
	case C.LBUG_INT32:
		var value C.int32_t
		status := C.lbug_value_get_int32(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get int32 value with status: %d", status)
		}
		return int32(value), nil
	case C.LBUG_INT16:
		var value C.int16_t
		status := C.lbug_value_get_int16(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get int16 value with status: %d", status)
		}
		return int16(value), nil
	case C.LBUG_INT128:
		var value C.lbug_int128_t
		status := C.lbug_value_get_int128(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get int128 value with status: %d", status)
		}
		return int128ToBigInt(value)
	case C.LBUG_INT8:
		var value C.int8_t
		status := C.lbug_value_get_int8(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get int8 value with status: %d", status)
		}
		return int8(value), nil
	case C.LBUG_UUID:
		var value *C.char
		status := C.lbug_value_get_uuid(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get uuid value with status: %d", status)
		}
		defer C.lbug_destroy_string(value)
		uuidString := C.GoString(value)
		return uuid.Parse(uuidString)
	case C.LBUG_UINT64:
		var value C.uint64_t
		status := C.lbug_value_get_uint64(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get uint64 value with status: %d", status)
		}
		return uint64(value), nil
	case C.LBUG_UINT32:
		var value C.uint32_t
		status := C.lbug_value_get_uint32(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get uint32 value with status: %d", status)
		}
		return uint32(value), nil
	case C.LBUG_UINT16:
		var value C.uint16_t
		status := C.lbug_value_get_uint16(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get uint16 value with status: %d", status)
		}
		return uint16(value), nil
	case C.LBUG_UINT8:
		var value C.uint8_t
		status := C.lbug_value_get_uint8(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get uint8 value with status: %d", status)
		}
		return uint8(value), nil
	case C.LBUG_DOUBLE:
		var value C.double
		status := C.lbug_value_get_double(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get double value with status: %d", status)
		}
		return float64(value), nil
	case C.LBUG_FLOAT:
		var value C.float
		status := C.lbug_value_get_float(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get float value with status: %d", status)
		}
		return float32(value), nil
	case C.LBUG_STRING:
		var outString *C.char
		status := C.lbug_value_get_string(&ladybugValue, &outString)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get string value with status: %d", status)
		}
		defer C.lbug_destroy_string(outString)
		return C.GoString(outString), nil
	case C.LBUG_TIMESTAMP:
		var value C.lbug_timestamp_t
		status := C.lbug_value_get_timestamp(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get timestamp value with status: %d", status)
		}
		return time.Unix(0, int64(value.value)*1000), nil
	case C.LBUG_TIMESTAMP_NS:
		var value C.lbug_timestamp_ns_t
		status := C.lbug_value_get_timestamp_ns(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get timestamp_ns value with status: %d", status)
		}
		return time.Unix(0, int64(value.value)), nil
	case C.LBUG_TIMESTAMP_MS:
		var value C.lbug_timestamp_ms_t
		status := C.lbug_value_get_timestamp_ms(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get timestamp_ms value with status: %d", status)
		}
		return time.Unix(0, int64(value.value)*1000000), nil
	case C.LBUG_TIMESTAMP_SEC:
		var value C.lbug_timestamp_sec_t
		status := C.lbug_value_get_timestamp_sec(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get timestamp_sec value with status: %d", status)
		}
		return time.Unix(int64(value.value), 0), nil
	case C.LBUG_TIMESTAMP_TZ:
		var value C.lbug_timestamp_tz_t
		status := C.lbug_value_get_timestamp_tz(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get timestamp_tz value with status: %d", status)
		}
		return time.Unix(0, int64(value.value)*1000), nil
	case C.LBUG_DATE:
		var value C.lbug_date_t
		status := C.lbug_value_get_date(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get date value with status: %d", status)
		}
		return ladybugDateToTime(value), nil
	case C.LBUG_INTERVAL:
		var value C.lbug_interval_t
		status := C.lbug_value_get_interval(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get interval value with status: %d", status)
		}
		return ladybugIntervalToDuration(value), nil
	case C.LBUG_INTERNAL_ID:
		var value C.lbug_internal_id_t
		status := C.lbug_value_get_internal_id(&ladybugValue, &value)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get internal_id value with status: %d", status)
		}
		return InternalID{TableID: uint64(value.table_id), Offset: uint64(value.offset)}, nil
	case C.LBUG_BLOB:
		var value *C.uint8_t
		var length C.uint64_t
		status := C.lbug_value_get_blob(&ladybugValue, &value, &length)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get blob value with status: %d", status)
		}
		defer C.lbug_destroy_blob(value)
		return C.GoBytes(unsafe.Pointer(value), C.int(length)), nil
	case C.LBUG_NODE:
		return ladybugNodeValueToGoValue(ladybugValue)
	case C.LBUG_REL:
		return ladybugRelValueToGoValue(ladybugValue)
	case C.LBUG_RECURSIVE_REL:
		return ladybugRecursiveRelValueToGoValue(ladybugValue)
	case C.LBUG_LIST, C.LBUG_ARRAY:
		return ladybugListValueToGoValue(ladybugValue)
	case C.LBUG_STRUCT, C.LBUG_UNION:
		return ladybugStructValueToGoValue(ladybugValue)
	case C.LBUG_MAP:
		return ladybugMapValueToGoValue(ladybugValue)
	case C.LBUG_DECIMAL:
		var outString *C.char
		status := C.lbug_value_get_decimal_as_string(&ladybugValue, &outString)
		if status != C.LbugSuccess {
			return nil, fmt.Errorf("failed to get string value of decimal type with status: %d", status)
		}
		goString := C.GoString(outString)
		C.lbug_destroy_string(outString)
		goDecimal, casting_error := decimal.NewFromString(goString)
		if casting_error != nil {
			return nil, fmt.Errorf("failed to convert decimal value with error: %w", casting_error)
		}
		return goDecimal, casting_error
	default:
		valueString := C.lbug_value_to_string(&ladybugValue)
		defer C.lbug_destroy_string(valueString)
		return C.GoString(valueString), fmt.Errorf("unsupported data type with type id: %d. the value is force-casted to string", logicalTypeId)
	}
}

// int128ToBigInt converts a ladybug_int128_t to a big.Int in Go.
func int128ToBigInt(value C.lbug_int128_t) (*big.Int, error) {
	var outString *C.char
	status := C.lbug_int128_t_to_string(value, &outString)
	if status != C.LbugSuccess {
		return nil, fmt.Errorf("failed to convert int128 to string with status: %d", status)
	}
	defer C.lbug_destroy_string(outString)
	valueString := C.GoString(outString)
	bigInt := new(big.Int)
	_, success := bigInt.SetString(valueString, 10)
	if !success {
		return nil, fmt.Errorf("failed to convert string to big.Int")
	}
	return bigInt, nil
}

// goMapToLadybugStruct converts a map of string to any to a ladybug_value representing
// a STRUCT. It returns an error if the map is empty.
func goMapToLadybugStruct(value map[string]any) (*C.lbug_value, error) {
	numFields := C.uint64_t(len(value))
	if numFields == 0 {
		return nil, fmt.Errorf("failed to create STRUCT value because the map is empty")
	}
	fieldNames := make([]*C.char, 0, len(value))
	fieldValues := make([]*C.lbug_value, 0, len(value))
	// Sort the keys to ensure the order is consistent.
	// This is useful for creating a LIST of STRUCTs because in Ladybug, all the
	// LIST elements must have the same type (i.e., the same order of fields).
	sortedKeys := make([]string, 0, len(value))
	for k := range value {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)
	for _, k := range sortedKeys {
		// Capture the CString once: free the exact pointer stored in fieldNames,
		// not a second freshly-allocated copy (`C.free(C.CString(k))` would free
		// a throwaway allocation and leak the one passed to create_struct).
		// ladybug_value_create_struct copies the names, so freeing them on return is
		// safe.
		cName := C.CString(k)
		fieldNames = append(fieldNames, cName)
		ladybugValue, err := goValueToLadybugValue(value[k])
		if err != nil {
			C.free(unsafe.Pointer(cName))
			return nil, fmt.Errorf("failed to convert value in the map with error: %w", err)
		}
		fieldValues = append(fieldValues, ladybugValue)
		defer C.lbug_value_destroy(ladybugValue)
		defer C.free(unsafe.Pointer(cName))
	}

	var ladybugValue *C.lbug_value
	status := C.lbug_value_create_struct(numFields, &fieldNames[0], &fieldValues[0], &ladybugValue)
	if status != C.LbugSuccess {
		return nil, fmt.Errorf("failed to create STRUCT value with status: %d", status)
	}
	return ladybugValue, nil
}

// goSliceOfMapItemsToLadybugMap converts a slice of MapItem to a ladybug_value
// representing a MAP. It returns an error if the slice is empty or if the keys
// in the slice are of different types or if the values in the slice are of
// different types.
func goSliceOfMapItemsToLadybugMap(slice []MapItem) (*C.lbug_value, error) {
	numItems := C.uint64_t(len(slice))
	if numItems == 0 {
		return nil, fmt.Errorf("failed to create MAP value because the slice is empty")
	}
	keys := make([]*C.lbug_value, 0, len(slice))
	values := make([]*C.lbug_value, 0, len(slice))
	for _, item := range slice {
		key, error := goValueToLadybugValue(item.Key)
		if error != nil {
			return nil, fmt.Errorf("failed to convert key in the slice with error: %w", error)
		}
		keys = append(keys, key)
		defer C.lbug_value_destroy(key)
		value, error := goValueToLadybugValue(item.Value)
		if error != nil {
			return nil, fmt.Errorf("failed to convert value in the slice with error: %w", error)
		}
		values = append(values, value)
		defer C.lbug_value_destroy(value)
	}
	var ladybugValue *C.lbug_value
	status := C.lbug_value_create_map(numItems, &keys[0], &values[0], &ladybugValue)
	if status != C.LbugSuccess {
		return nil, fmt.Errorf("failed to create MAP value with status: %d. please make sure all the keys are of the same type and all the values are of the same type", status)
	}
	return ladybugValue, nil
}

// goSliceToLadybugList converts a slice of any to a ladybug_value representing a LIST.
// It returns an error if the slice is empty or if the values in the slice are of
// different types.
func goSliceToLadybugList(slice []any) (*C.lbug_value, error) {
	numItems := C.uint64_t(len(slice))
	if numItems == 0 {
		return nil, fmt.Errorf("failed to create LIST value because the slice is empty")
	}
	values := make([]*C.lbug_value, 0, len(slice))
	for _, item := range slice {
		value, error := goValueToLadybugValue(item)
		if error != nil {
			return nil, fmt.Errorf("failed to convert value in the slice with error: %w", error)
		}
		values = append(values, value)
		defer C.lbug_value_destroy(value)
	}
	var ladybugValue *C.lbug_value
	status := C.lbug_value_create_list(numItems, &values[0], &ladybugValue)
	if status != C.LbugSuccess {
		return nil, fmt.Errorf("failed to create LIST value with status: %d. please make sure all the values are of the same type", status)
	}
	return ladybugValue, nil
}

// goValueToLadybugValue converts a Go value to a ladybug_value.
func goValueToLadybugValue(value any) (*C.lbug_value, error) {
	if value == nil {
		return C.lbug_value_create_null(), nil
	}
	var ladybugValue *C.lbug_value
	switch v := value.(type) {
	case bool:
		ladybugValue = C.lbug_value_create_bool(C.bool(v))
	case int:
		ladybugValue = C.lbug_value_create_int64(C.int64_t(v))
	case int64:
		ladybugValue = C.lbug_value_create_int64(C.int64_t(v))
	case int32:
		ladybugValue = C.lbug_value_create_int32(C.int32_t(v))
	case int16:
		ladybugValue = C.lbug_value_create_int16(C.int16_t(v))
	case int8:
		ladybugValue = C.lbug_value_create_int8(C.int8_t(v))
	case uint:
		ladybugValue = C.lbug_value_create_uint64(C.uint64_t(v))
	case uint64:
		ladybugValue = C.lbug_value_create_uint64(C.uint64_t(v))
	case uint32:
		ladybugValue = C.lbug_value_create_uint32(C.uint32_t(v))
	case uint16:
		ladybugValue = C.lbug_value_create_uint16(C.uint16_t(v))
	case uint8:
		ladybugValue = C.lbug_value_create_uint8(C.uint8_t(v))
	case float64:
		ladybugValue = C.lbug_value_create_double(C.double(v))
	case float32:
		ladybugValue = C.lbug_value_create_float(C.float(v))
	case string:
		// ladybug_value_create_string takes a const char* and copies it, so the
		// CString must be freed here — otherwise every string parameter bind
		// (i.e. nearly every query) leaks the heap allocation.
		cs := C.CString(v)
		ladybugValue = C.lbug_value_create_string(cs)
		C.free(unsafe.Pointer(cs))
	case time.Time:
		if timeHasNanoseconds(v) {
			ladybugValue = C.lbug_value_create_timestamp_ns(timeToLadybugTimestampNs(v))
		} else {
			ladybugValue = C.lbug_value_create_timestamp(timeToLadybugTimestamp(v))
		}
	case time.Duration:
		interval := durationToLadybugInterval(v)
		ladybugValue = C.lbug_value_create_interval(interval)
	case map[string]any:
		return goMapToLadybugStruct(v)
	case []MapItem:
		return goSliceOfMapItemsToLadybugMap(v)
	case []any:
		return goSliceToLadybugList(v)
	default:
		if reflect.TypeOf(value).Kind() == reflect.Slice {
			sliceValue := reflect.ValueOf(value)
			slice := make([]any, sliceValue.Len())
			for i := 0; i < sliceValue.Len(); i++ {
				slice[i] = sliceValue.Index(i).Interface()
			}
			return goSliceToLadybugList(slice)
		}
		return nil, fmt.Errorf("unsupported type: %T", v)
	}
	return ladybugValue, nil
}
