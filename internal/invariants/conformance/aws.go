package conformance

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// AWS is an AWS protocol fixture for one account. Every service answers each
// call with an empty success in its own wire protocol (EC2 and query XML,
// JSON, REST-JSON, REST-XML), so the whole collector runs, and four listings
// are scripted with real pages: EC2 instances, GuardDuty findings, RDS
// instances and IAM roles. Point the AWS SDK at it with AWS_ENDPOINT_URL and
// static keys; every service and region then reaches it, and the request's
// signature says which one it is for.
type AWS struct {
	Account string
	// Instances, DBs and Roles are how many of each the account holds, per
	// region for the regional ones; Findings is how many GuardDuty findings
	// each instance carries.
	Instances, DBs, Roles, Findings int
	// PageSize is how many of a scripted listing one page holds.
	PageSize int

	mu    sync.Mutex
	calls map[string]int
}

// AWSProtocol names AWS requests and renders AWS errors.
type AWSProtocol struct{}

// The scripted operations, as Fault.Op names them: "<service>:<Action>".
const (
	OpEC2Instances     = "ec2:DescribeInstances"
	OpGuardDutyList    = "guardduty:ListFindings"
	OpGuardDutyGet     = "guardduty:GetFindings"
	OpRDSInstances     = "rds:DescribeDBInstances"
	OpIAMRoles         = "iam:GetAccountAuthorizationDetails"
	fixtureDetector    = "fixture"
	defaultAWSPageSize = 5
)

// Calls is how many requests the fixture answered for op.
func (a *AWS) Calls(op string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls[op]
}

// Parse reads the service and region from the request's SigV4 credential
// scope, the operation from its target header, form Action or REST route,
// and the page from its continuation token.
func (AWSProtocol) Parse(r *http.Request) Request {
	service, region := signedScope(r)
	op := service + ":" + awsAction(r, service)
	page := 1
	if token := continuation(r); token != "" {
		if n, err := strconv.Atoi(token); err == nil {
			page = n
		} else {
			page = 2
		}
	}
	return Request{Op: op, Scope: region, Page: page}
}

// WriteError answers with the error AWS gives for the class, in the
// service's protocol, naming the refused action the way AWS does.
func (AWSProtocol) WriteError(w http.ResponseWriter, r *http.Request, c Class, op string) {
	service, _ := signedScope(r)
	code, status, msg := "InternalFailure", http.StatusInternalServerError, "We encountered an internal error. Please try again."
	switch c {
	case Forbidden:
		code, status = "AccessDenied", http.StatusForbidden
		if service == "ec2" {
			code = "UnauthorizedOperation"
		}
		msg = "User: arn:aws:sts::111111111111:assumed-role/acme-reader/vulngraph is not authorized to perform: " + op + " because no identity-based policy allows the " + op + " action"
	case Throttle:
		code, status, msg = "ThrottlingException", http.StatusBadRequest, "Rate exceeded"
		if service == "ec2" {
			code, status = "RequestLimitExceeded", http.StatusServiceUnavailable
		}
	}
	switch protocolOf(r, service) {
	case protoJSON, protoRESTJSON:
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.Header().Set("X-Amzn-Errortype", code)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": msg})
	case protoEC2:
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `<Response><Errors><Error><Code>%s</Code><Message>%s</Message></Error></Errors><RequestID>fixture</RequestID></Response>`, code, xmlEscape(msg))
	default:
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error><RequestId>fixture</RequestId></ErrorResponse>`, code, xmlEscape(msg))
	}
}

// ServeHTTP answers one AWS call.
func (a *AWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "unsigned request", http.StatusBadRequest)
		return
	}
	req := AWSProtocol{}.Parse(r)
	a.mu.Lock()
	if a.calls == nil {
		a.calls = map[string]int{}
	}
	a.calls[req.Op]++
	a.mu.Unlock()
	switch req.Op {
	case "sts:GetCallerIdentity":
		writeQuery(w, "GetCallerIdentity", fmt.Sprintf(`<Arn>arn:aws:iam::%s:user/fixture</Arn><UserId>AIDAFIXTURE</UserId><Account>%s</Account>`, a.Account, a.Account))
	case OpEC2Instances:
		a.instances(w, r, req)
	case "organizations:DescribeOrganization", "organizations:ListRoots":
		// A standalone account: no organization, so no SCP applies.
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"AWSOrganizationsNotInUseException","message":"Your account is not a member of an organization."}`)
	case "iam:GenerateCredentialReport":
		writeQuery(w, "GenerateCredentialReport", `<State>COMPLETE</State>`)
	case "iam:GetCredentialReport":
		writeQuery(w, "GetCredentialReport", `<Content>`+base64.StdEncoding.EncodeToString([]byte(credentialReport))+`</Content>`+
			`<ReportFormat>text/csv</ReportFormat><GeneratedTime>2026-01-01T00:00:00Z</GeneratedTime>`)
	case "guardduty:ListDetectors":
		writeJSON(w, map[string]any{"detectorIds": []string{fixtureDetector}})
	case OpGuardDutyList:
		a.findingIDs(w, req)
	case OpGuardDutyGet:
		a.findings(w, r, req)
	case OpRDSInstances:
		a.databases(w, req)
	case OpIAMRoles:
		a.roles(w, req)
	default:
		empty(w, r)
	}
}

func (a *AWS) pageSize() int {
	if a.PageSize > 0 {
		return a.PageSize
	}
	return defaultAWSPageSize
}

// window is the [from, to) of one page of n items and the next page's
// number, 0 on the last page.
func (a *AWS) window(page, n int) (from, to, next int) {
	from = (page - 1) * a.pageSize()
	to = min(from+a.pageSize(), n)
	if to < n {
		next = page + 1
	}
	return max(from, 0), to, next
}

// InstanceID is the fixture's i-th instance in region.
func (a *AWS) InstanceID(region string, i int) string {
	return fmt.Sprintf("i-0%s%02d%06d", a.Account[len(a.Account)-4:], regionIndex(region), i)
}

func (a *AWS) instances(w http.ResponseWriter, r *http.Request, req Request) {
	from, to, next := a.window(req.Page, a.Instances)
	var b strings.Builder
	b.WriteString(`<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>fixture</requestId><reservationSet><item><ownerId>` + a.Account + `</ownerId><instancesSet>`)
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, `<item><instanceId>%s</instanceId><instanceType>t3.micro</instanceType><instanceState><code>16</code><name>running</name></instanceState>`+
			`<privateIpAddress>10.0.1.%d</privateIpAddress><vpcId>vpc-0acme000000000001</vpcId><subnetId>subnet-0acme000000000a1</subnetId>`+
			`<metadataOptions><httpTokens>required</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions></item>`, a.InstanceID(req.Scope, i), 10+i%200)
	}
	b.WriteString(`</instancesSet></item></reservationSet>`)
	if next > 0 {
		fmt.Fprintf(&b, `<nextToken>%d</nextToken>`, next)
	}
	b.WriteString(`</DescribeInstancesResponse>`)
	w.Header().Set("Content-Type", "text/xml")
	_, _ = io.WriteString(w, b.String())
}

func (a *AWS) findingIDs(w http.ResponseWriter, req Request) {
	n := a.Instances * a.Findings
	from, to, next := a.window(req.Page, n)
	ids := make([]string, 0, to-from)
	for i := from; i < to; i++ {
		ids = append(ids, fmt.Sprintf("%s%02d%028x", a.Account[len(a.Account)-2:], regionIndex(req.Scope), i))
	}
	page := map[string]any{"findingIds": ids}
	if next > 0 {
		page["nextToken"] = strconv.Itoa(next)
	}
	writeJSON(w, page)
}

func (a *AWS) findings(w http.ResponseWriter, r *http.Request, req Request) {
	var body struct {
		FindingIDs []string `json:"findingIds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid GetFindings body", http.StatusBadRequest)
		return
	}
	rows := make([]map[string]any, 0, len(body.FindingIDs))
	for _, id := range body.FindingIDs {
		if len(id) <= 4 {
			http.Error(w, "invalid finding id", http.StatusBadRequest)
			return
		}
		parsed, err := strconv.ParseInt(id[4:], 16, 32)
		if err != nil || parsed < 0 || parsed > 1_000_000 {
			http.Error(w, "invalid finding id", http.StatusBadRequest)
			return
		}
		i := int(parsed)
		instance := a.InstanceID(req.Scope, i/max(a.Findings, 1))
		rows = append(rows, map[string]any{"id": id, "accountId": a.Account, "region": req.Scope, "severity": 5,
			"type":     fmt.Sprintf("Fixture:EC2/Threat%02d", i%max(a.Findings, 1)),
			"title":    "Fixture finding " + id,
			"resource": map[string]any{"resourceType": "Instance", "instanceDetails": map[string]string{"instanceId": instance}}})
	}
	writeJSON(w, map[string]any{"findings": rows})
}

// DBID is the fixture's i-th database in region.
func (a *AWS) DBID(region string, i int) string {
	return fmt.Sprintf("arn:aws:rds:%s:%s:db:acme-db-%03d", region, a.Account, i)
}

func (a *AWS) databases(w http.ResponseWriter, req Request) {
	from, to, next := a.window(req.Page, a.DBs)
	var b strings.Builder
	b.WriteString(`<DBInstances>`)
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, `<DBInstance><DBInstanceIdentifier>acme-db-%03d</DBInstanceIdentifier><DBInstanceArn>%s</DBInstanceArn>`+
			`<Engine>postgres</Engine><DBInstanceStatus>available</DBInstanceStatus><PubliclyAccessible>false</PubliclyAccessible>`+
			`<StorageEncrypted>true</StorageEncrypted></DBInstance>`, i, a.DBID(req.Scope, i))
	}
	b.WriteString(`</DBInstances>`)
	if next > 0 {
		fmt.Fprintf(&b, `<Marker>%d</Marker>`, next)
	}
	writeQuery(w, "DescribeDBInstances", b.String())
}

// RoleARN is the fixture's i-th role.
func (a *AWS) RoleARN(i int) string {
	return fmt.Sprintf("arn:aws:iam::%s:role/acme-role-%03d", a.Account, i)
}

func (a *AWS) roles(w http.ResponseWriter, req Request) {
	from, to, next := a.window(req.Page, a.Roles)
	trust := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)
	var b strings.Builder
	b.WriteString(`<RoleDetailList>`)
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, `<member><RoleName>acme-role-%03d</RoleName><Arn>%s</Arn><RoleId>AROAFIXTURE%06d</RoleId><Path>/</Path>`+
			`<CreateDate>2024-01-01T00:00:00Z</CreateDate><AssumeRolePolicyDocument>%s</AssumeRolePolicyDocument></member>`, i, a.RoleARN(i), i, trust)
	}
	b.WriteString(`</RoleDetailList>`)
	if next > 0 {
		fmt.Fprintf(&b, `<IsTruncated>true</IsTruncated><Marker>%d</Marker>`, next)
	} else {
		b.WriteString(`<IsTruncated>false</IsTruncated>`)
	}
	writeQuery(w, "GetAccountAuthorizationDetails", b.String())
}

// credentialReport is the IAM credential report of an account whose root
// user has no keys and MFA on.
const credentialReport = "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active," +
	"access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service," +
	"access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service," +
	"cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated\n" +
	"<root_account>,arn:aws:iam::111111111111:root,2024-01-01T00:00:00+00:00,not_supported,no_information,not_supported,not_supported,true," +
	"false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"

// The AWS wire protocols.
const (
	protoQuery    = "query"
	protoEC2      = "ec2"
	protoJSON     = "json"
	protoRESTJSON = "rest-json"
	protoRESTXML  = "rest-xml"
	protoCBOR     = "cbor"
)

// restXML are the services that speak REST-XML.
var restXML = map[string]bool{"s3": true, "route53": true, "cloudfront": true, "s3-control": true}

func protocolOf(r *http.Request, service string) string {
	switch {
	case strings.EqualFold(r.Header.Get("Smithy-Protocol"), "rpc-v2-cbor"):
		return protoCBOR
	case r.Header.Get("X-Amz-Target") != "":
		return protoJSON
	case strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded"):
		if service == "ec2" {
			return protoEC2
		}
		return protoQuery
	case restXML[service]:
		return protoRESTXML
	}
	return protoRESTJSON
}

// empty answers a call nothing scripts with what an account that holds
// nothing of it returns.
func empty(w http.ResponseWriter, r *http.Request) {
	service, _ := signedScope(r)
	switch protocolOf(r, service) {
	case protoEC2:
		w.Header().Set("Content-Type", "text/xml")
		action := awsAction(r, service)
		_, _ = fmt.Fprintf(w, `<%sResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>fixture</requestId></%sResponse>`, action, action)
	case protoQuery:
		writeQuery(w, awsAction(r, service), "")
	case protoRESTXML:
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Result></Result>`)
	case protoCBOR:
		w.Header().Set("Content-Type", "application/cbor")
		w.Header().Set("Smithy-Protocol", "rpc-v2-cbor")
		_, _ = w.Write([]byte{0xa0}) // an empty CBOR map
	case protoJSON:
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = io.WriteString(w, `{}`)
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}
}

func writeQuery(w http.ResponseWriter, action, result string) {
	w.Header().Set("Content-Type", "text/xml")
	_, _ = fmt.Fprintf(w, `<%sResponse><%sResult>%s</%sResult><ResponseMetadata><RequestId>fixture</RequestId></ResponseMetadata></%sResponse>`,
		action, action, result, action, action)
}

func writeJSON(w http.ResponseWriter, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

// signedScope is the service and region a SigV4 signature was made for:
// "Credential=AKID/20260101/us-east-1/ec2/aws4_request".
func signedScope(r *http.Request) (service, region string) {
	_, cred, ok := strings.Cut(r.Header.Get("Authorization"), "Credential=")
	if !ok {
		return "", ""
	}
	cred, _, _ = strings.Cut(cred, ",")
	parts := strings.Split(cred, "/")
	if len(parts) < 5 {
		return "", ""
	}
	return parts[3], parts[2]
}

// awsAction is the operation a request calls.
func awsAction(r *http.Request, service string) string {
	if target := r.Header.Get("X-Amz-Target"); target != "" {
		_, op, _ := strings.Cut(target, ".")
		return op
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err == nil {
			return r.PostForm.Get("Action")
		}
		return ""
	}
	if service == "guardduty" {
		switch p := strings.Trim(r.URL.Path, "/"); {
		case p == "detector":
			return "ListDetectors"
		case strings.HasSuffix(p, "/findings/get"):
			return "GetFindings"
		case strings.HasSuffix(p, "/findings"):
			return "ListFindings"
		}
	}
	return r.Method + " " + r.URL.Path
}

// continuation is a request's page token, wherever its protocol carries it.
func continuation(r *http.Request) string {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err == nil {
			for _, k := range []string{"NextToken", "Marker"} {
				if v := r.PostForm.Get(k); v != "" {
					return v
				}
			}
		}
		return ""
	}
	if r.Body == nil || r.Method != http.MethodPost {
		return ""
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return ""
	}
	r.Body = io.NopCloser(strings.NewReader(string(b)))
	var body struct {
		NextToken string `json:"nextToken"`
	}
	if json.Unmarshal(b, &body) != nil {
		return ""
	}
	return body.NextToken
}

func regionIndex(region string) int {
	sum := 0
	for _, c := range region {
		sum += int(c)
	}
	return sum % 100
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
