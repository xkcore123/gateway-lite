'use strict';
'require view';
'require form';
'require fs';
'require poll';
'require rpc';
'require uci';
'require ui';
'require validation';

const namePattern = /^[a-zA-Z0-9_]{1,48}$/;
const nameHint = '请使用 1 至 48 个英文字母、数字或下划线';
const dnsLabel = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const families = { ipv4: 'IPv4', ipv6: 'IPv6' };
const siteFamilies = { dual: '双栈', ...families };
const savedCredential = '\u2022'.repeat(8);
const storeCredential = rpc.declare({ object: 'qingdu.credentials', method: 'store', params: ['value', 'kind'], expect: { '': {} }, reject: true, nobatch: true });
const revealCredential = rpc.declare({ object: 'qingdu.credentials', method: 'reveal', params: ['name'], expect: { '': {} }, reject: true, nobatch: true });

function validHost(host, record = false) {
	return host.length <= 253 && host.split('.').every(label => label.length <= 63 && dnsLabel.test(record ? label.replace(/^_/, '') : label));
}

function validACMEHosts(raw, domain) {
	const names = raw.trim().split(/\s+/);
    if (domain) return validHost(domain) && names.length <= 20 && new Set(names).size === names.length && names.every(name => {
        const host = name.replace(/^\*\./, '');
        return validHost(host) && (host === domain || host.endsWith('.' + domain));
    });
	const base = names[0].replace(/^\*\./, '');
	return validHost(base) && (names.length === 1 ||
		(names.length === 2 && names.includes(base) && names.includes('*.' + base)));
}

function validHTTPHosts(raw) {
	const names = (raw || '').trim().split(/\s+/);
	if (names.length > 20 || new Set(names).size !== names.length) return '最多填写 20 个不同的域名或公网 IP';
	for (const name of names) {
		if (name.startsWith('*.')) return '泛域名须选择 DNS 验证（DNS-01）';
		if (name.includes(':')) {
			if (ipv6(name) !== name || !/^[23]/.test(name) || /^2001:db8:/.test(name)) return '请使用规范的公网 IPv6 地址';
		} else if (/^\d+(\.\d+){3}$/.test(name)) {
			const ip = validation.parseIPv4(name);
			if (!ip || ip.join('.') !== name || ip[0] >= 224 || /^(?:0|10|127|169\.254|172\.(?:1[6-9]|2\d|3[01])|192\.168|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./.test(name)) return '请使用公网 IPv4 地址';
		} else if (!validHost(name)) return '请填写小写域名或公网 IP';
	}
	return true;
}

function hostPort(host, port) {
	return (host && host.includes(':') ? '[' + host + ']' : host) + ':' + port;
}

function ipv6(host) {
	if (!host || !host.includes(':') || !/^[a-f0-9:.]+$/i.test(host)) return null;
	try {
		// URL 标准化压缩与完整地址，避免同一 IPv6 主机用不同拼写重复注册。
		const address = new URL('http://[' + host + ']').hostname.slice(1, -1);
		return /^::ffff:[^:]+:[^:]+$/.test(address) ? null : address;
	}
	catch (err) { return null; }
}

function direct6(r) {
	return r['.type'] === 'forward' && (r.target || '').startsWith('::');
}

function webAccess(r) {
	return r['.type'] === 'web_access' || (r['.type'] === 'forward' && r.target === 'web' && r.proto === 'tcp' && +r.port === +r.dest);
}

function forwardPurpose(r) {
	if (webAccess(r)) return 'Web 外网访问';
	if (direct6(r)) return 'IPv6 主机放行';
	if (r.target === 'local' && r.port === r.dest) return '本机放行';
	return '端口转发';
}

function effectiveRoute(r) {
	return r['.type'] === 'web_access' ? { ...r, '.type': 'forward', proto: 'tcp', target: 'web', dest: r.port } : r;
}

function canRewriteSource(r) {
	return r['.type'] === 'stun' && r.proto === 'tcp' && r.nat46 !== '1' && ['web', 'local'].includes(r.target);
}

function canLimit(r) {
	return ['forward', 'stun'].includes(r['.type']) && r.nat46 !== '1' && !direct6(r) && !['none', 'web', 'local'].includes(r.target);
}

function validTarget(host, family, proto, nat46, forward) {
	if (!forward && host === 'none' && nat46 !== '1') return true;
	if (!host) return '请填写目标地址';
	const parts = host.trim().split(/\s+/);
	if (parts.length > 4) return '同一规则最多填写 4 个地址或域名';
	if (parts.length > 1) {
		for (const part of parts) {
			if (['web', 'local', 'none'].includes(part) || part.startsWith('::')) return '多目标请使用后端地址或域名';
			const valid = validTarget(part, family, proto, nat46, false);
			if (valid !== true) return valid;
		}
		return true;
	}
	if (host.includes('.') && !/^[\d.]+$/.test(host) && validHost(host)) return true;
	if (forward && host.startsWith('::')) {
		const suffix = ipv6(host);
		return (family === 'ipv6' && nat46 !== '1' && /^::[0-9a-f]{1,4}(:[0-9a-f]{1,4}){0,3}$/i.test(host) &&
			suffix && suffix !== '::' && suffix !== '::1') || '请选择同族 IPv6 转发，主机后缀请填 ::42 这样的非零地址，最多四组十六进制数';
	}
	if (nat46 === '1') {
		if (host === 'web' || host === 'local') return '跨族转发需要指定内网主机地址';
		family = family === 'ipv4' ? 'ipv6' : 'ipv4';
	}
	if (host === 'web' || host === 'local') return proto === 'tcp' || '本机服务仅支持 TCP';
	if (family === 'ipv6') {
		const address = ipv6(host);
		const prefix = address && parseInt(address.split(':')[0], 16);
		return (prefix & 0xe000) === 0x2000 || (prefix & 0xfe00) === 0xfc00 ||
			'请填写全球单播或 ULA 的裸 IPv6 地址';
	}
	const ip = validation.parseIPv4(host);
	return ip && ip.join('.') === host && /^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)/.test(host) ||
		'请填写私有 IPv4 地址';
}

function validServer(value, family) {
	const parts = /^(?:\[([^\]]+)\]|([^:\[\]]+)):(\d{1,5})$/.exec(value);
	if (!parts || +parts[3] < 1 || +parts[3] > 65535) return '请填写域名:端口、IPv4:端口或 [IPv6]:端口';
	if (parts[1]) {
		const address = ipv6(parts[1]);
		return address && (!family || family === 'ipv6' && !/^(?:::1?$|fe[89ab]|ff)/.test(address)) || '请检查服务器 IPv6 地址和所选地址族';
	}
	const host = parts[2];
	if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
		const ip = validation.parseIPv4(host);
		const unicast = ip && ip[0] !== 127 && (ip[0] < 224 || ip[0] >= 240) &&
			!['0.0.0.0', '255.255.255.255'].includes(host) && !host.startsWith('169.254.');
		return ip && ip.join('.') === host && (!family || family === 'ipv4' && unicast) || '请检查服务器 IPv4 地址和所选地址族';
	}
	return validHost(family ? host : host.toLowerCase()) || '请填写有效的服务器域名';
}

function validServers(raw, family) {
	const servers = (raw || '').trim().split(/\s+/);
	if (!servers[0]) return '请填写 STUN 服务器';
	for (const [i, server] of servers.entries()) {
		const result = validServer(server, family);
		if (result !== true) return '第 ' + (i + 1) + ' 个 STUN 服务器 · ' + result;
	}
	return true;
}

function validPool(raw, family, proto) {
	if (raw && raw.trim()) return validServers(raw, family);
	const tcp = proto === 'tcp' && uci.get('qingdu', 'main', 'tcp_servers_' + family);
	if (tcp && tcp.trim()) return validServers(tcp, family);
	return validServers(uci.get('qingdu', 'main', 'servers_' + family), family) === true ||
		'请填写服务器，或先在「网关设置 → STUN 与保活」保存对应地址族的服务器';
}

function validMailbox(value) {
	const parts = /^([a-z0-9_+%-]+(?:\.[a-z0-9_+%-]+)*)@([^@]+)$/i.exec(value);
	return !!parts && value.length <= 254 && parts[1].length <= 64 && validHost(parts[2].toLowerCase()) || '请填写有效的邮箱地址';
}

function validSiteHost(host, family, cert) {
	if (cert && uci.get('qingdu', cert, 'mode') === 'acme') {
		if ((host.includes(':') || validation.parseIPv4(host)) && uci.get('qingdu',cert,'challenge') !== 'http') return 'IP 站点需要包含此 IP 的 PEM 证书或 HTTP-01';
		const domains = (uci.get('qingdu', cert, 'host') || '').trim().split(/\s+/);
		if (!domains.includes(host) && !domains.includes(host.replace(/^[^.]+\./, '*.')))
			return 'ACME 证书未覆盖站点域名，泛域名仅匹配一级子域';
	}
	if (host.includes(':')) {
		if (!ipv6(host)) return '请填写裸 IPv6 地址，省略方括号和端口';
		return family !== 'ipv4' || '请选用 IPv6 或双栈监听';
	}
	if (validation.parseIPv4(host)) {
		if (family === 'ipv6') return '请选用 IPv4 或双栈监听';
	}
	return validHost(host) || '请填写小写域名或 IP 地址';
}

function validQBEndpoint(value, dest) {
	if (!value) return true;
	if (dest !== 'mapped') return '联动 qBittorrent 时目标端口请填写 mapped';
	if (validURL(value, false) === true) {
		const url = new URL(value);
		const host = url.hostname.replace(/^\[|\]$/g, '');
		const privateIP = /^(?:10\.|127\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)/.test(host) && validation.parseIPv4(host);
		if (!value.includes('?') && url.port !== '0' && url.pathname.endsWith('/api/v2/app/setPreferences') &&
			(url.protocol === 'https:' || privateIP || host === '::1' || (ipv6(host) && /^f[cd]/.test(host)))) return true;
	}
	return '请填写完整的 setPreferences 地址，HTTP 限内网 IP 或回环地址';
}

function familyOf(r) {
	return r.family || (r['.type'] === 'site' ? 'dual' : 'ipv4');
}

function sameFamily(a, b) {
	return a === 'dual' || b === 'dual' || a === b;
}

function followsPort(rule) {
	return rule.dest === 'mapped' && !!rule.mapping;
}

function portRange(raw) {
	if (!/^\d+(?:-\d+)?$/.test(raw || '')) return null;
	const [first, end] = String(raw).split('-').map(Number);
	if (first < 1 || first > 65535 || (end != null && (end <= first || end > 65535 || end - first >= 256))) return null;
	return [first, end ?? first];
}

function validStunLookup(raw, family) {
	if (!raw) return true;
	const [name, addr, ...rest] = raw.split(' | ');
	if (!namePattern.test(name) || rest.length) return '请选择逻辑接口，或填 接口名 | 绑定地址';
	if (addr == null) return true;
	if (addr.startsWith('~')) {
		const pattern = addr.slice(1);
		if (!pattern || new TextEncoder().encode(pattern).length > 128 || /\s|\(\?[=!<]|\\[1-9]/.test(pattern)) return '请在 ~ 后填写 1 至 128 字节的 Go 正则';
		try { new RegExp(pattern); } catch (err) { return 'STUN 绑定地址正则无效'; }
		return true;
	}
	const ip = family === 'ipv4' && validation.parseIPv4(addr);
	const v6 = family === 'ipv6' && ipv6(addr);
	return (ip && ip.join('.') === addr && ip[0] !== 127 && ip[0] < 224 && addr !== '0.0.0.0' && !addr.startsWith('169.254.')) ||
		(v6 && !/^(?:::1?$|fe[89ab]|ff)/.test(v6)) || '请填写与入口地址族一致的接口单播地址';
}

function validLease(rule) {
	if (!rule.natpmp_gateway && !rule.upnp_url) return true;
	if (familyOf(rule) !== 'ipv4' || rule.natpmp_gateway && rule.upnp_url) return '上游租约仅支持 IPv4，请选择一种方式';
	let host = rule.natpmp_gateway;
	if (rule.upnp_url?.startsWith('auto:')) host = rule.upnp_url.slice(5);
	else if (rule.upnp_url) {
		const match = /^http:\/\/([\d.]+):(\d+)\/[^?#\s]*$/.exec(rule.upnp_url);
		if (!match || +match[2] < 1 || +match[2] > 65535 || rule.upnp_url.length > 1024) return '请填写含端口和路径的 HTTP 控制地址';
		host = match[1];
	}
	const ip = validation.parseIPv4(host);
	return ip && ip.join('.') === host && (ip[0] === 10 || ip[0] === 192 && ip[1] === 168 || ip[0] === 172 && ip[1] >= 16 && ip[1] <= 31 ||
		ip[0] === 100 && ip[1] >= 64 && ip[1] <= 127) || '上游网关须为私有或共享 IPv4 地址';
}

function checkPort(rule, rows) {
	const site = rule['.type'] === 'site';
	const rewrite = rule.rewrite_source === '1';
	if (rule.rewrite_source && !['0', '1'].includes(rule.rewrite_source)) return '源端口修改开关须为 0 或 1';
	if (rewrite && (!canRewriteSource(rule) || !Number.isInteger(+rule.dest) || +rule.dest === +rule.port))
		return '源端口修改需要本机 TCP 服务，服务端口须固定且与 STUN 本地端口不同';
	const only = rule['.type'] === 'stun' && rule.target === 'none';
	if (only && (rule.dest || rule.mapping || rule.endpoint || rule.nat46 === '1')) return '仅打洞时请清空目标端口、跟随映射、qB 联动及跨族选项';
	if (!site && (rule.filter || rule.access_log === '1' || Object.keys(forwardLimits).some(k => rule[k])) && !canLimit(rule))
		return '名单、日志和配额只适用于同族内网 DNAT';
	const family = familyOf(rule);
	const ports = portRange(rule.port);
	if (!ports && !(direct6(rule) && rule.port === 'mapped')) return '请填 1 至 65535 的端口号，连续范围每条最多 256 个端口';
	if (ports && ports[0] !== ports[1] && (rule['.type'] !== 'forward' || rule.target === 'web')) return 'STUN 与 Web 入口须使用单个端口';
	if (direct6(rule)) {
		if (family !== 'ipv6' || rule.nat46 === '1' || !namePattern.test(rule.lookup || '') || rule.lookup === (uci.get('qingdu', 'main', 'wan6') || 'wan6'))
			return 'IPv6 后缀放行需关闭跨族转发并指定独立的内网逻辑接口';
		if (rule.dest && rule.dest !== rule.port) return 'IPv6 后缀放行的目标端口须留空或与入口一致';
		if (rule.port === 'mapped') {
			const source = rows.find(r => r['.name'] === rule.mapping);
			if (!source || source['.type'] !== 'stun' || source.enabled !== '1' || source.nat46 === '1' || followsPort(source))
				return '请选择已启用、关闭跨族转发且未跟随其他端口的 STUN 规则';
		} else if (rule.mapping) return '固定端口的 IPv6 后缀放行无需选择映射';
		return true;
	}
	if (!site && !only && (rule.dest !== 'mapped' || ports[0] !== ports[1])) {
		const dest = portRange(rule.dest);
		if (!dest || dest[1] - dest[0] !== ports[1] - ports[0]) return '入口和目标须为等长的端口范围或两个单端口';
	}
	if (rule['.type'] === 'stun') {
		const lease = validLease(rule);
		if (lease !== true) return lease;
		const valid = validStunLookup(rule.lookup, family);
		if (valid !== true) return valid;
	}
	if (rule.dest === 'mapped' && ['web', 'local'].includes(rule.target))
		return '本机服务需要固定的目标端口';
	if (rule.dest === 'mapped' && (rule['.type'] === 'forward' || rule.mapping)) {
		const source = rows.find(r => r['.name'] === rule.mapping);
		if (!source || source['.type'] !== 'stun' || source.enabled !== '1' || familyOf(source) !== family ||
			source.nat46 === '1' || rule.nat46 === '1')
			return '跟随端口需要同地址族的已启用 STUN 规则，双方均须关闭跨族转发';
		if (rule.mapping === rule['.name'] || followsPort(source))
			return '不能跟随自身或已跟随其他端口的 STUN 规则';
		if (rule['.type'] === 'stun' && rule.endpoint)
			return '请在提供目标端口的 STUN 规则上配置 qBittorrent 联动';
	}
	if (rule['.type'] === 'stun' && rule.target === 'local' && +rule.port === +rule.dest)
		return 'STUN 本地端口与本机服务端口须不同';
	if (rule['.type'] === 'forward' && rule.lookup) {
        if (rule.target !== 'web' && validStunLookup(rule.lookup, family) !== true) return '请检查入口接口和地址';
        if (rule.target === 'web' && (family !== 'ipv6' || !namePattern.test(rule.lookup))) return 'Web 取址接口需要 IPv6';
    }
	let webFound = false;
	for (const row of rows) {
		const other = effectiveRoute(row);
		if (other['.name'] === rule['.name'] || other.enabled !== '1' || direct6(other) || (other['.type'] === 'site' && other.mapping) ||
			!['site', 'forward', 'stun'].includes(other['.type']) || !sameFamily(family, familyOf(other))) continue;
		const otherSite = other['.type'] === 'site';
		if (otherSite && +other.port === +rule.dest) webFound = true;
		const otherPorts = portRange(other.port);
		if (otherPorts && (site || rule.proto === 'tcp') && (otherSite || other.proto === 'tcp')) {
			const otherRewrite = other.rewrite_source === '1';
			if (rewrite && !(otherSite && rule.target === 'web') && +rule.dest >= otherPorts[0] && +rule.dest <= otherPorts[1] ||
				otherRewrite && !(site && other.target === 'web') && +other.dest >= ports[0] && +other.dest <= ports[1] ||
				rewrite && otherRewrite && +rule.dest === +other.dest) return '改写后的服务端口与其他入口冲突';
		}
		if (!otherPorts || ports[1] < otherPorts[0] || otherPorts[1] < ports[0]) continue;
		if (site && otherSite) {
			if (rule.default_site === '1' && other.default_site === '1') return '同一监听地址族和端口只能有一个默认站点，已指定 ' + other['.name'];
			if ((ipv6(rule.host) || rule.host) === (ipv6(other.host) || other.host)) return '此地址族已存在相同主机和端口的站点';
			if (!!rule.cert !== !!other.cert) return '同一地址族的同端口站点须统一使用 HTTP 或 HTTPS';
		}
		else if (site || otherSite) {
			const route = site ? other : rule;
			const direct = route['.type'] === 'forward' && route.target === 'web' && +route.port === +route.dest;
			if (route.proto === 'tcp' && !direct) return '此地址族的 TCP 入口与 Web 监听冲突';
		}
		else if (rule.proto === other.proto) return '此地址族的协议和端口已被其他入口占用';
	}
	if (webAccess(rule) && !webFound) return '请在「Web 服务」启用监听 ' + families[family] + ' ' + rule.port + ' 的主站点，或关闭该端口的外网访问';
	return site || rule.target !== 'web' || webFound || '目标端口须有同地址族的已启用 Web 站点';
}

function validatePort(id, v) {
	// LuCI validates the port before updating the visibility of later fields.
	const rule = { ...this.section.formvalue(id), '.name': id, '.type': this.section.sectiontype, port: v };
	if (rule['.type'] !== 'site') rule.target = rule['_target_' + routeTargetFamily(rule)];
	if (['local', 'web'].includes(rule.target)) rule.dest = rule._local_port;
	if (!canRewriteSource(rule)) delete rule.rewrite_source;
	if (rule['.type'] === 'stun') {
		if (rule.mapping || rule.dest !== 'mapped') delete rule.endpoint;
		if (rule.family === 'ipv6') {
			delete rule.natpmp_gateway;
			delete rule.upnp_url;
		}
	}
	if (webAccess(rule)) return '同端口请在「Web 服务」中设置外网访问';
	if (rule['.type'] === 'stun' && rule.target === 'none') {
		delete rule.dest;
		delete rule.mapping;
		delete rule.endpoint;
	} else if (direct6(rule)) {
		rule.lookup = rule._lan_lookup;
		delete rule.dest;
		if (v !== 'mapped') delete rule.mapping;
	} else if (rule.dest !== 'mapped') {
		delete rule.mapping;
	}
	if (rule['.type'] === 'forward' && rule.target === 'web') rule.lookup = rule.family === 'ipv6' ? rule._web_lookup : '';
	if (!canLimit(rule)) {
		for (const key of [...Object.keys(forwardLimits), 'filter', 'access_log']) delete rule[key];
	}
	return checkPort(rule, this.section.draftRows || uci.sections('qingdu'));
}

const lanSources = ['host6', 'odhcpd6', 'mac6'];
const interfaceSources = ['interface4', 'interface6', ...lanSources];

function validDdnsInterval(source, value) {
	const min = interfaceSources.includes(source) || source === 'forward6' ? 30 : 60;
	return (/^[0-9]+$/.test(value) && +value >= min && +value <= 86400) ||
		'检查间隔须为 %d 至 86400 秒的整数'.format(min);
}

function validSitePath(value, row = {}) {
    if (value?.startsWith('~^')) {
		if (row.action === 'static' || row.action === 'proxy' && row.rewrite) return '正则路径只支持保留原路径的反代、跳转或固定文本';
        try { new RegExp(value.slice(1)); } catch { return '正则表达式无效'; }
        return value.length > 2 && new TextEncoder().encode(value.slice(1)).length <= 512 || '请检查正则路径长度';
    }
	if (value && new TextEncoder().encode(value).length > 2048) return '路径前缀最多 2048 字节';
	return ((value || '').startsWith('/') && !/[?#%\\\s]/.test(value) && value.split('/').slice(1).every(part => part && part !== '.' && part !== '..')) ||
		'请填写规范的路径前缀，如 /api，不含末尾斜杠、查询参数或转义符';
}

function validProxyPath(v) {
	return !v || v === '/' || v.startsWith('/') && validSitePath(v) === true || '请填写规范的绝对路径，如 / 或 /api';
}

function validProxyHeaders(raw, response = false) {
	if (!raw) return true;
	if (new TextEncoder().encode(raw).length > 8192) return '反代头最多 8192 字节';
	for (const line of raw.split('\n')) {
		if (!line.trim()) continue;
		const key = line.split(':', 1)[0];
		if (!line.includes(':') || !/^[!#$%&'*+.^_\x60|~a-zA-Z0-9-]+$/.test(key) || /[\x00-\x08\x0a-\x1f\x7f]/.test(line))
			return '每行填写一个 名称: 值';
		if (/^(host|content-length|transfer-encoding|connection|trailer|upgrade|te|keep-alive|proxy-connection|proxy-authorization|proxy-authenticate)$/i.test(key))
			return '请移除主机和连接控制头';
		if (response && /^(content-encoding|content-range)$/i.test(key)) return '请移除内容编码和范围头';
		if (!response && /^(forwarded|x-forwarded-for|x-forwarded-host|x-forwarded-proto|x-real-ip)$/i.test(key)) return '请移除来源头';
	}
	return true;
}

function validRenewDays(v) {
	return !v || (/^[0-9]+$/.test(v) && Number(v) >= 1 && Number(v) <= 60) || '续期窗口须为 1 至 60 天';
}

function usableForward6(rule) {
	return rule && rule.family === 'ipv6' && (webAccess(rule) || direct6(rule) || rule['.type'] === 'forward' && rule.target === 'web');
}

function validLookupURLs(value) {
	const urls = (value || '').trim().split(/\s+/);
	return (urls.length <= 5 && urls.every(url => url.startsWith('https://') && validURL(url, true) === true)) ||
		'请填写 1 至 5 个 HTTPS 查询地址，用空格分隔';
}

function validAddressFilter(match) {
	if (!match || new TextEncoder().encode(match).length > 128 || /\s/.test(match)) return '网卡地址筛选须为 1 至 128 字节，不含空白';
	if (/^\d+$/.test(match)) return (+match >= 1 && +match <= 65535) || '网卡地址序号须为 1 至 65535';
	if (match === '^' || match.startsWith('*')) return /^\*[\da-f:.]+$/i.test(match) || '请填写网卡地址前缀或后缀';
	try {
		if (/\(\?[=!<]|\\[1-9]/.test(match)) return '请使用 Go 正则表达式，不支持环视或反向引用';
		new RegExp(match);
	} catch (err) { return '网卡地址正则表达式无效'; }
	return true;
}

function validDdnsInterface(source, raw) {
	const [name, ...parts] = (raw || '').split(' | ');
	if (!namePattern.test(name || '')) return '请填写取址逻辑接口名';
	if (parts.length) return ['interface4', 'interface6'].includes(source) ? validAddressFilter(parts.join(' | ')) : '只有指定逻辑接口取址支持地址筛选';
	if (lanSources.includes(source) && (name === (uci.get('qingdu', 'main', 'wan6') || 'wan6') ||
		source === 'mac6' && name === (uci.get('qingdu', 'main', 'wan') || 'wan')))
		return '请选择设备所在的内网接口，例如 lan';
	return true;
}

function validDdnsTarget(source, value) {
	if (source === 'mac6')
		return /^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$/i.test(value || '') && value !== '00:00:00:00:00:00' || '请填写单播 MAC 地址，如 02:11:22:33:44:55';
	if (source === 'odhcpd6')
		return /^[a-f0-9]{2}(:?[a-f0-9]{2}){1,129}$/i.test(value || '') || '请填写 DHCPv6 客户端的十六进制 DUID';
	const suffix = (value || '').replace(/^fe80/i, '');
	return (suffix.startsWith('::') && validTarget(suffix, 'ipv6', 'tcp', '0', true) === true) ||
		'请填写固定的 IPv6 主机后缀或链路本地地址，如 ::42 或 fe80::42';
}

function recordType(r) {
	if (r.source === 'static') return r.record_type;
	if (r.source === 'stun_txt') return 'TXT';
	const v6 = r.source === 'stun' ? uci.get('qingdu', r.mapping, 'family') === 'ipv6' : ['wan6', 'interface6', ...lanSources, 'forward6', 'script6', 'https6'].includes(r.source);
	return v6 ? 'AAAA' : 'A';
}

function checkReference(r, field, type) {
	const target = r[field] && uci.get('qingdu', r[field]);
	if (!target || target.enabled !== '1' || ![].concat(type).includes(target['.type']))
		throw new TypeError(r['.name'] + ' · ' + (r[field] ? '请启用或重新选择引用的规则 ' + r[field] : '请选择要引用的已启用规则'));
}

// GridSection 只在表格中保存启用开关。各页签解析完后再核对启用中的规则，覆盖只切换开关的情况。
function checkBindings(liteOnly, closing = new Set()) {
	if (uci.get('qingdu', 'main', 'enabled') !== '1') return;
	const rows = uci.sections('qingdu').filter(r => r.enabled === '1' && !closing.has(r['.name'])).map(effectiveRoute);
	const records = new Map();
	const owners = new Map();
	const paths = new Set();
	const clients = new Set();
	const main = rows.find(r => r['.type'] === 'global' && r['.name'] === 'main');
	for (const family of Object.keys(families)) {
		for (const key of ['servers_', 'tcp_servers_', 'tcp_keepalive_']) {
			const pool = main?.[key + family];
			if (pool && pool.trim() && validServers(pool, family) !== true) throw new TypeError(families[family] + ' 全局 STUN 列表无效');
		}
	}
	for (const r of rows) {
		if (r.filter) {
			checkReference(r, 'filter', 'waf');
			if (!usableFilter(uci.get('qingdu', r.filter))) throw new TypeError(r['.name'] + ' · 请在「访问防护」为 ' + r.filter + ' 填写允许或拒绝来源，并选择拦截模式');
		}
        if (r.keepalive && r.keepalive !== 'off' && (r.proto !== 'tcp' || validServers(r.keepalive,familyOf(r)) !== true)) throw new TypeError(r['.name'] + ' · 请检查 TCP 保活目标');
		if (r['.type'] === 'job') {
			const valid = validSchedule(r.action, r.schedule || '');
			if (valid !== true) throw new TypeError(r['.name'] + ' · ' + valid);
		}
		if (r['.type'] === 'job' && r.action === 'group') {
            const tasks = (r.tasks || '').trim().split(/\s+/);
            if (!tasks[0] || tasks.length > 16 || new Set(tasks).size !== tasks.length || !tasks.every(id => rows.some(item => item['.type'] === 'job' && item['.name'] === id && item.action !== 'group' && item.schedule === '@manual')))
                throw new TypeError(r['.name'] + ' · 需要 1～16 个不同的仅手动子任务');
        }
		validateLimits(r);
		if (r['.type'] === 'job' && r.action === 'script' && r.schedule === '@stun') {
			checkReference(r, 'mapping', 'stun');
			if (!namePattern.test(r.script || '')) throw new TypeError(r['.name'] + ' · 请填写脚本文件名');
		}
		if (r['.type'] === 'job' && r.action === 'webhook') {
			if (r.schedule === '@cert') checkReference(r, 'mapping', 'cert');
			else if (r.schedule === '@ddns') checkReference(r, 'mapping', 'ddns');
			else if (r.mapping || r.schedule === '@stun') checkReference(r, 'mapping', 'stun');
			const valid = validWebhook(r);
			if (valid !== true) throw new TypeError(r['.name'] + ' · ' + valid);
		}
		if (r['.type'] === 'job' && r.action === 'mail') {
			checkReference(r, 'mapping', 'stun');
			const valid = r.schedule === '@stun' && validServer(r.server, null) === true && validMailbox(r.email) === true &&
				validMailbox(r.recipient) === true && namePattern.test(r.secret || '');
			if (!valid) throw new TypeError(r['.name'] + ' · 请检查邮件触发时间、SMTPS 服务器、收发邮箱和凭据');
		}
		if (r['.type'] === 'job' && r.action === 'check') {
			checkReference(r, 'mapping', ['stun', 'forward', 'web_access']);
			const valid = validProbeURL(r.endpoint || '');
			if (valid !== true) throw new TypeError(r['.name'] + ' · ' + valid);
			if (!namePattern.test(r.secret || '')) throw new TypeError(r['.name'] + ' · ' + nameHint);
		}
		if (r['.type'] === 'waf' && r.engine === 'crs' && liteOnly)
			throw new TypeError(r['.name'] + ' · 请先安装 Coraza 版，再启用 CRS');
		if (r['.type'] === 'cert' && r.mode === 'acme' && validRenewDays(r.renew_days) !== true)
			throw new TypeError(r['.name'] + ' · ' + validRenewDays(r.renew_days));
		if (r['.type'] === 'cert' && r.mode === 'acme') {
			const valid = validateOrder(r);
			if (valid !== true) throw new TypeError(r['.name'] + ' · ' + valid);
		}
		if (r['.type'] === 'ddns') {
			const interval = validDdnsInterval(r.source, r.interval || '300');
			if (interval !== true) throw new TypeError(r['.name'] + ' · ' + interval);
			if (['https4', 'https6'].includes(r.source)) {
				const valid = validLookupURLs(r.lookup);
				if (valid !== true) throw new TypeError(r['.name'] + ' · ' + valid);
			}
			if (r.source === 'forward6') {
				checkReference(r, 'mapping', ['forward', 'web_access']);
				if (!usableForward6(uci.get('qingdu', r.mapping))) throw new TypeError(r['.name'] + ' · 请选择 IPv6 主机放行或 Web 转发规则');
			}
			if (interfaceSources.includes(r.source)) {
				if (r.lookup?.endsWith(' | @online') && validURL(r.online_url, true) !== true) throw new TypeError(r['.name'] + ' · 联网择址需要 HTTPS 查询地址');
				const iface = validDdnsInterface(r.source, r.lookup);
				if (iface !== true) throw new TypeError(r['.name'] + ' · ' + iface);
				if (lanSources.includes(r.source)) {
					const target = validDdnsTarget(r.source, r.target);
					if (target !== true) throw new TypeError(r['.name'] + ' · ' + target);
				}
			}
			if (['script4', 'script6'].includes(r.source) && !namePattern.test(r.script || ''))
				throw new TypeError(r['.name'] + ' · 请填写取址脚本文件名');
			if (['stun', 'stun_txt'].includes(r.source)) checkReference(r, 'mapping', 'stun');
			const providerError = dnsProviderError(r);
			if (providerError) throw new TypeError(r['.name'] + ' · ' + providerError);
			if (r.compare_dns === '1' && (r.source === 'stun_txt' || r.proxied === '1')) throw new TypeError(r['.name'] + ' · 解析回查仅适用于直连 A 或 AAAA 记录');
			if (['noip', 'dynu', 'dyndns','pubyun'].includes(r.provider) && (!r.user || /[:\r\n]/.test(r.user) || !namePattern.test(r.secret || '')))
				throw new TypeError(r['.name'] + ' · 请检查用户名和凭据');
			if (r.provider === 'callback') {
				const valid = validWebhook(r);
				if (valid !== true) throw new TypeError(r['.name'] + ' · ' + valid);
			}
            if (r.multi === '1' && (r.provider !== 'cloudflare' || !['interface4','interface6'].includes(r.source) || r.record_id || r.compare_dns === '1' || / \| (@|\d+$)/.test(r.lookup)))
                throw new TypeError(r['.name'] + ' · 多值模式请选 Cloudflare 网卡来源并清空序号、记录 ID 和回查选项');
            if (r.source === 'static' && (!r.content || !r.record_type || r.provider === 'cloudflare' && !r.record_id)) throw new TypeError(r['.name'] + ' · 固定记录缺少内容、类型或 ID');
			if (r.provider === 'cloudflare') {
				if (!namePattern.test(r.secret || '')) throw new TypeError(r['.name'] + ' · 请填写凭据');
				if (r.ttl && !validTTL(r.ttl)) throw new TypeError(r['.name'] + ' · TTL 须为 1 或 60～86400 秒');
				if (r.proxied && (r.source === 'stun_txt' || !['0', '1'].includes(r.proxied))) throw new TypeError(r['.name'] + ' · 仅 A/AAAA 可设代理');
				if (r.proxied === '1' && r.ttl && +r.ttl !== 1) throw new TypeError(r['.name'] + ' · 代理记录须使用自动 TTL');
				if (r.zone && !/^[a-f0-9]{32}$/i.test(r.zone)) throw new TypeError(r['.name'] + ' · 请检查 Cloudflare 区域 ID');
				const key = [r.host, recordType(r)].join('/').toLowerCase();
				const id = (r.record_id || '').toLowerCase();
				if (id && (r.source === 'stun_txt' || !/^[a-f0-9]{32}$/.test(id))) throw new TypeError(r['.name'] + ' · 请检查 Cloudflare 记录 ID');
				const ids = records.get(key) || new Set();
				if (ids.size && (!id || ids.has('') || ids.has(id))) throw new TypeError(r['.name'] + ' · 同名同类型的规则须分别绑定不同记录 ID');
				ids.add(id);
				records.set(key, ids);
			} else if (!['script', 'callback'].includes(r.provider)) {
				const key = dnsTarget(r);
				if (owners.has(key)) throw new TypeError(r['.name'] + ' · 与 ' + owners.get(key) + ' 重复写入同一 DNS 记录，请检查来源和线路');
				owners.set(key, r['.name']);
			}
			continue;
		}
		if (!['site', 'stun', 'forward'].includes(r['.type'])) continue;
		if (r['.type'] === 'site') {
			if (r.basic_secret && !namePattern.test(r.basic_secret)) throw new TypeError(r['.name'] + ' · 请填写有效的认证凭据');
			if (r.mapping && (r.site_concurrency || r.cors_origins)) throw new TypeError(r['.name'] + ' · 跨域来源和并发数仅可在主站设置');
			const origins = validOrigins(r.cors_origins);
			if (origins !== true) throw new TypeError(r['.name'] + ' · ' + origins);
			if (r.action === 'proxy') {
				const proxy = validRequestProxy(r.proxy, r.proxy_secret);
				if (proxy !== true) throw new TypeError(r['.name'] + ' · ' + proxy);
				for (const valid of [validProxyPath(r.rewrite), validProxyPath(r.health_path), validProxyHeaders(r.headers), validProxyHeaders(r.response_headers, true)]) {
					if (valid !== true) throw new TypeError(r['.name'] + ' · ' + valid);
				}
				if (r.health_path && (r.upstream || '').split(' | ').length > 8)
					throw new TypeError(r['.name'] + ' · 健康检查最多支持 8 个上游');
			}
			if (r.mapping) {
				checkReference(r, 'mapping', 'site');
				if (uci.get('qingdu', r.mapping, 'mapping')) throw new TypeError(r['.name'] + ' · 请选择主站点');
				const valid = validSitePath(r.path, r);
				if (valid !== true) throw new TypeError(r['.name'] + ' · ' + valid);
				const key = r.mapping + r.path;
				if (paths.has(key)) throw new TypeError(r['.name'] + ' · 同一主站点下的路径前缀重复');
				paths.add(key);
				continue;
			}
			if (r.cert) checkReference(r, 'cert', 'cert');
			if (r.policy) checkReference(r, 'policy', 'waf');
			if (r.access_log && !['0', '1'].includes(r.access_log)) throw new TypeError(r['.name'] + ' · 访问日志开关须为 0 或 1');
		}
		const family = familyOf(r);
		let result = r['.type'] === 'site' ? validSiteHost(r.host || '', family, r.cert) : validTarget(r.target || '', family, r.proto, r.nat46, r['.type'] === 'forward');
		if (result === true && r['.type'] === 'stun') result = validPool(r.server, family, r.proto);
		if (result === true && r['.type'] === 'stun') result = validQBEndpoint(r.endpoint, r.dest);
		if (result === true) result = checkPort(r, rows);
		if (result !== true) throw new TypeError(r['.name'] + ' · ' + result);
		if (r['.type'] === 'stun' && r.endpoint) {
			const url = new URL(r.endpoint);
			const key = url.hostname + ':' + (url.port || (url.protocol === 'https:' ? '443' : '80')) + url.pathname;
			if (clients.has(key)) throw new TypeError(r['.name'] + ' · 同一个 qBittorrent 实例只能跟随一条穿透规则');
			clients.add(key);
		}
	}
}

// An OpenWrt redirect may have additional source/destination constraints.
// Report potential overlaps without disabling a legitimate split by address.
function redirectOverlaps(rows, redirects) {
	const warnings = new Set();
	for (const rule of Object.values(redirects)) {
		if (['0', 'false', 'off', 'no'].includes(rule.enabled) || String(rule.target || 'DNAT').toUpperCase() !== 'DNAT') continue;
		const protocols = [rule.proto || 'tcp udp'].flat().join(' ').toLowerCase().split(/[\s,]+/);
		const family = rule.family || 'any';
		const ranges = [rule.src_dport || '1-65535'].flat().join(' ').split(/[\s,]+/);
		for (const row of rows) {
			if (row.enabled !== '1' || !['forward', 'stun'].includes(row['.type']) || direct6(row)) continue;
			if (['ipv4', 'ipv6'].includes(family) && familyOf(row) !== family) continue;
			if (!protocols.some(p => ['all', 'any', 'tcpudp', row.proto, row.proto === 'tcp' ? '6' : '17'].includes(p))) continue;
			const ingress = row.rewrite_source === '1' ? row.dest : row.port;
			const ports = portRange(ingress);
			if (!ports) continue;
			for (const range of ranges) {
				const match = /^(\d+)(?:[-:](\d+))?$/.exec(range);
				if (match && ports[0] <= +(match[2] || match[1]) && ports[1] >= +match[1]) {
					warnings.add(row['.name'] + ' · ' + row.proto.toUpperCase() + ' ' + ingress + ' 与 ' + (rule.name || rule['.name'] || 'WAN 重定向') + ' 可能重叠');
				}
			}
		}
	}
	return [...warnings];
}

async function warnRedirects() {
	if (uci.get('qingdu', 'main', 'enabled') !== '1') return;
	const rows = uci.sections('qingdu').map(effectiveRoute);
	if (!rows.some(r => r.enabled === '1' && ['forward', 'stun'].includes(r['.type']) && !direct6(r))) return;
	const redirects = await L.resolveDefault(fs.exec('/usr/sbin/qingdu', ['redirects']).then(result =>
		result.code === 0 ? JSON.parse(result.stdout) : null), null);
	if (!Array.isArray(redirects)) {
		ui.addNotification(null, E('p', {}, '当前无法读取防火墙重定向，仅检查了轻渡内部端口。'), 'warning');
		return;
	}
	for (const warning of redirectOverlaps(rows, redirects))
		ui.addNotification(null, E('p', {}, warning + '，请核对防火墙中的来源和目标地址。'), 'warning');
}

function validURL(value, httpsOnly) {
	try {
		const url = new URL(value);
		if (!url.username && !url.password && !url.hash &&
			(url.protocol === 'https:' || (!httpsOnly && url.protocol === 'http:')))
			return true;
	}
	catch (err) { /* Show a local validation message below. */ }
	return httpsOnly ? '请填写完整的 HTTPS 地址' : '请填写完整的 HTTP 或 HTTPS 地址';
}

function validUpstream(value, action) {
	const targets = (value || '').split(' | ');
	if (action !== 'proxy' && targets.length > 1) return '重定向只支持一个目标 URL';
	// 浏览器 URL 解析器不接受 IPv6 区域标识。仅在校验链路本地反代地址时移除接口名，保存原值。
	for (const target of targets) {
		let raw = target.trim();
		if (action === 'proxy')
			raw = raw.replace(/^(https?:\/\/\[fe[89ab][0-9a-f]:[0-9a-f:.]+)%25[\w.-]{1,15}\]/i, '$1]');
		const result = validURL(raw, false);
		if (result !== true) return result;
	}
	return true;
}

function loadStatus() {
	return L.resolveDefault(Promise.all([
		fs.read('/tmp/run/qingdu/status.json').then(JSON.parse),
		fs.read('/tmp/run/qingdu.pid')
	]).then(async ([state, pid]) => {
		if (!Number.isInteger(state.pid) || state.pid <= 0 || state.pid !== Number(pid)) return null;
		// procd 在异常退出后的重启等待期仍保留上一个 PID 文件。
		try {
			const tasks = await fs.list('/proc/' + state.pid + '/task');
			return tasks.some(task => task.name === String(state.pid)) ? state : null;
		}
		catch (err) {
			// 仅有轻渡读权限的账号无法列举 /proc，使用已核对的两个 PID。
			if (err.name === 'PermissionError' || (err.name === 'RPCError' && err.message.includes('-32002'))) return state;
			return null;
		}
	}), null);
}

function setText(node, value) {
	if (node.textContent !== String(value))
		node.textContent = String(value);
	return node;
}

function updateStatus(root, state) {
	const enabled = uci.get('qingdu', 'main', 'enabled') === '1';
	const running = state && state.enabled;
	const service = root.querySelector('.qd-service');
	service.dataset.active = running ? '1' : '0';
	setText(service, running ? (state.error ? '配置应用失败' : '运行中') : enabled ? '未取得运行状态' : '已停用');
	setText(root.querySelector('.qd-version'), state ? state.edition + ' · ' + state.version + (state.revision ? '-' + state.revision : '') : '服务状态');
	for (const item of root.querySelectorAll('[data-counter]')) {
		const count = state && state[item.dataset.counter];
		setText(item, Number.isFinite(count) ? count.toLocaleString('zh-CN') : '—');
	}
	// Keep the original status intact for later renders of the same snapshot.
	const rules = { ...state?.rules };
	for (const node of root.querySelectorAll('[data-manual]')) {
		const name = node.dataset.manual;
		const result = state?.dns_actions?.[name] || state?.cert_actions?.[name] || state?.test_actions?.[name] || '';
		setText(node.querySelector('small'), result);
		const history = node.querySelector('details');
		if (history) {
			let entries = state?.history?.[name] || [];
			if (uci.get('qingdu', name, '.type') === 'stun') {
				const server = rules[name]?.match(/ · 第 (\d+) 个 STUN 服务器(?= · |$)/);
				if (server) {
					rules[name] = rules[name].replace(server[0], '');
					entries = ['最近应答的 STUN 服务器为列表第 ' + server[1] + ' 项', ...entries];
				}
			}
			history.hidden = !entries.length;
			setText(history.querySelector('div'), entries.join('\n'));
		}
		for (const button of node.querySelectorAll('button'))
			button.disabled = !running || !!state.error || !!state.paused?.[name] || !Object.hasOwn(rules, name) || result === '正在处理';
	}
	const probe = root.querySelector('.qd-probe');
	for (const stats of root.querySelectorAll('.qd-stats'))
		stats.disabled = !running || !!state.error;
	if (probe) probe.disabled = !running || !!state.error || !uci.sections('qingdu', 'job')
		.some(r => r.enabled === '1' && r.action === 'check' && !state.paused?.[r['.name']] && Object.hasOwn(rules, r['.name']));
	setText(root.querySelector('.qd-firewall'), rules.firewall || '');
	setText(root.querySelector('.qd-error'), state && state.error ? '应用配置失败 · ' + state.error : '');
	for (const node of root.querySelectorAll('[data-rule]')) {
		const name = node.dataset.rule;
		const active = uci.get('qingdu', name, 'enabled') === '1';
		const note = Object.prototype.hasOwnProperty.call(rules, name) ? rules[name] : null;
		setText(node, note || (active ? enabled ? '等待生效' : '网关已停用' : '已停用'));
	}
}

const modules = [
	['ddns', '动态域名', 'IP 变了，自动更新域名解析。'],
	['site', 'Web 服务', '用域名访问 qBittorrent、aria2 等网页服务。'],
	['forward', '端口转发与放行', '转发到其他地址或端口，或直接放行 IPv6 主机和路由器本机服务。'],
	['stun', 'STUN 穿透', '获取上游 NAT 分配的公网 IP 和端口。'],
	['job', '计划任务', '定时执行，或在地址、证书变化时发送通知。'],
	['cert', 'HTTPS 证书', '导入或自动续签 Web 服务用的证书。'],
	['waf', '访问防护', '按 IP 放行或拒绝访问，也可限制 Web 请求频率。'],
	['global', '网关设置', '启停轻渡，设置外网接口和共用的 STUN 服务器。']
];

function openTab(event) {
	const button = event.currentTarget;
	const link = button.closest('.cbi-map').querySelector('.cbi-tabmenu > li[data-tab="' + button.dataset.qdTab + '"] > a');
	if (link) {
		link.click();
		link.focus();
	}
}

function overview(map) {
	const section = map.section(form.TypedSection, 'overview', '总览');
	section.render = function() {
		const counters = [['requests', 'Web 请求'], ['blocked', 'WAF 拦截'], ['observed', '观察命中']];
		return E('div', { 'class': 'qd-overview', 'data-tab': 'overview', 'data-tab-title': '总览' }, [
			E('div', { 'class': 'qd-metrics' }, [
				E('div', {}, [E('small', { 'class': 'qd-version' }, '服务状态'), E('strong', { 'class': 'qd-service' }, '—')]),
				...counters.map(([key, label]) => E('div', {}, [E('small', {}, label), E('strong', { 'data-counter': key }, '—')]))
			]),
			E('p', { 'class': 'qd-firewall' }),
			E('div', { 'class': 'qd-error alert-message warning', 'role': 'alert' }),
			E('div', { 'class': 'qd-links' }, modules.map(([type, title, description]) => {
				const rows = type === 'global' ? null : uci.sections('qingdu', type).filter(r => !webAccess(r));
				return E('button', { 'type': 'button', 'class': 'qd-link', 'data-qd-tab': type, 'click': openTab }, [
					E('strong', {}, title), E('span', {}, description),
					rows ? E('small', {}, rows.length ? rows.filter(rule => rule.enabled === '1').length + ' / ' + rows.length + ' 条已启用' : '暂无规则') : ''
				]);
			}))
		]);
	};
}

function trafficButton() {
	const stats = E('button', { 'class': 'btn cbi-button qd-stats', 'type': 'button', 'disabled': 'disabled' }, '刷新转发连接与流量');
	stats.addEventListener('click', ui.createHandlerFn(stats, async () => {
		try {
			const result = await fs.exec('/etc/init.d/qingdu', ['stats']);
			if (result.code !== 0) throw new Error('请检查服务状态');
			ui.addNotification(null, E('p', {}, '已请求采样，连接数和流量将显示在对应规则的「运行状态」中。'), 'info');
		} catch (err) {
			ui.addNotification(null, E('p', {}, '采样失败 · ' + err.message));
		}
	}));
	return stats;
}

function modalTabs(section, basic, ...groups) {
	section.tab('basic', '常用设置');
	const placement = new Map(basic.split(' ').map(key => [key, 'basic']));
	for (const [id, title, keys] of groups) {
		section.tab(id, title);
		for (const key of keys.split(' ')) placement.set(key, id);
	}
	section.tab('advanced', '高级设置');
	for (const option of section.children) {
		if (option.modalonly) option.tab = placement.get(option.option) || 'advanced';
	}
	section.addModalOptions = function(modal, id) {
		modal.selected_tab = 'basic';
		modal.draftRows = editedRows(modal.map);
		const order = new Map(Array.from(placement.keys(), (key, index) => [key, index]));
		modal.children.sort((a, b) => (order.get(a.option) ?? Infinity) - (order.get(b.option) ?? Infinity));
		// LuCI normally parses siblings in parallel. Validate the whole dialog
		// before an asynchronous credential write can leave an unused file.
		const parse = modal.map.parse.bind(modal.map);
		modal.map.parse = async function() {
			for (const option of modal.children) {
				if (!option.isActive(id)) continue;
				option.triggerValidation(id);
				const value = option.formvalue(id);
				if (option.isValid(id) && (option.rmempty || option.optional || value != null && value !== '')) continue;
				const message = option.title + ' · ' + (option.getValidationError(id) || '请填写此项');
				this.root.querySelector('li[data-tab="' + option.tab + '"] > a')?.click();
				this.findElement('data-field', option.cbid(id))?.querySelector('input:not([type=hidden]), select, textarea, [tabindex]')?.focus();
				ui.addNotification(null, E('p', {}, message));
				throw new TypeError(message);
			}
			await parse();
		};
	};
}

function grid(map, type, title, description, summary) {
	const s = map.section(form.GridSection, type, title, description);
	s.anonymous = false;
	s.addremove = true;
	s.hidetitle = true;
	s.addbtntitle = '添加规则';
	s.modaltitle = id => title + ' · ' + id;
	s.renderSectionPlaceholder = () => E('span', {}, '暂无规则。');
	s.renderSectionAdd = function(extra) {
		const box = form.GridSection.prototype.renderSectionAdd.call(this, extra);
		const input = box.querySelector('input');
		if (input) {
			input.placeholder = '规则名，例如 nas';
			input.maxLength = 48;
			input.setAttribute('aria-label', title + '规则名');
			input.setAttribute('aria-describedby', 'qd-name-' + type);
			box.appendChild(E('small', { 'id': 'qd-name-' + type, 'class': 'qd-name-help' }, '规则名可用字母、数字和下划线。添加后勾选「启用」，再保存并应用。'));
		}
		return box;
	};
	s.handleAdd = function(ev, name) {
		if (!namePattern.test(name) || name === 'firewall' || uci.get('qingdu', name) || name in Object.prototype) {
			ui.addNotification(null, E('p', {}, namePattern.test(name) ? '规则名已占用，请换一个名称' : nameHint));
			return;
		}
		return form.GridSection.prototype.handleAdd.call(this, ev, name);
	};
	s.handleModalSave = function(modal, ev) {
		// LuCI 保存弹窗后会重绘父表单。保留主表单的草稿，等全页保存时统一校验。
		const drafts = [];
		for (const section of map.children) {
			for (const id of section.cfgsections()) {
				for (const option of section.children) {
					const widget = option.getUIElement(id);
					if (!widget) continue;
					const value = widget.getValue();
					if (value !== (option.cfgvalue(id) ?? option.default))
						drafts.push({ option, id, value });
				}
			}
		}
		return form.GridSection.prototype.handleModalSave.call(this, modal, ev).then(() => {
			for (const { option, id, value } of drafts) {
				const widget = option.getUIElement(id);
				if (!widget || widget.getValue() === value) continue;
				widget.setValue(value);
				option.triggerValidation(id);
			}
		});
	};
	const enabled = field(s, form.Flag, 'enabled', '启用');
	enabled.editable = true;
	enabled.modalonly = false;
	const detail = s.option(form.DummyValue, '_summary', '规则内容');
	detail.modalonly = false;
	detail.textvalue = id => setText(E('span'), summary(uci.get('qingdu', id)));
	const state = s.option(form.DummyValue, '_status', '运行状态');
	state.modalonly = false;
	state.textvalue = id => E('span', { 'data-rule': id }, '—');
    if (['ddns','site','web_access','forward','stun'].includes(type)) {
		const hours = optional(s, 'active_hours', type === 'ddns' ? '每日同步时段' : '每日开放时段',
			'按路由器本地时间，支持跨午夜，例如 22:00-06:00。留空全天。' + (type === 'ddns' ? '时段外暂停更新，已发布的解析记录继续保留。' : ''));
        hours.validate = (id,v) => !v || /^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$/.test(v) && v.slice(0,5) !== v.slice(-5) || '请用 HH:MM-HH:MM';
    }
    return s;
}

function field(s, widget, key, label, hint) {
	const o = s.option(widget, key, label, hint);
	o.modalonly = s.sectiontype !== 'global';
	o.rmempty = false;
	// LuCI 的 Flag 每次解析都会调用 write，表格里只需提交有变化的开关。
	if (widget === form.Flag) {
		o.write = function(id, value) {
			if (uci.get('qingdu', id, key) !== value)
				return form.Flag.prototype.write.call(this, id, value);
		};
	}
	return o;
}

function value(s, key, label, placeholder, hint) {
	const o = field(s, form.Value, key, label, hint);
	o.placeholder = placeholder || '';
	return o;
}

function namedValue(s, key, label, placeholder, hint) {
	const o = value(s, key, label, placeholder, hint);
	o.validate = (id, v) => namePattern.test(v) || nameHint;
	return o;
}

function number(s, key, label, fallback, min, max, hint) {
	const o = value(s, key, label, null, hint);
	o.default = String(fallback);
	o.datatype = 'range(%d,%d)'.format(min, max);
	return o;
}

const requestLimits = { timeout: [1, 15], retries: [0, 20], retry_interval: [1, 3600] };
const forwardLimits = { max_connections: [1, 1000000], rate_kib: [1, 10000000], rate_in_kib: [1, 10000000], rate_out_kib: [1, 10000000] };
for (const prefix of ['ip_', 'port_', 'flow_']) {
    for (const suffix of ['rate_kib', 'rate_in_kib', 'rate_out_kib']) forwardLimits[prefix + suffix] = [1, 10000000];
}
forwardLimits.ip_connections = forwardLimits.port_connections = [1, 1000000];
const limits = {
	forward: forwardLimits,
	stun: { ...forwardLimits, timeout: [1, 10], attempts: [1, 8], retry_interval: [1, 60] },
	ddns: { first_delay: [0, 3600], force_interval: [60, 2592000], ...requestLimits },
	site: { header_timeout: [1, 300], site_concurrency: [1, 65535], ip_concurrency: [1, 128], header_kib: [1, 32], connect_timeout: [1,120], cache_kib: [1,4096], cache_seconds: [1,86400],
        ...Object.fromEntries(['send_kib','receive_kib','ip_send_kib','ip_receive_kib','stream_send_kib','stream_receive_kib'].map(k => [k,[1,1000000]])) },
	job: requestLimits
};

function validateLimits(r) {
	const type = r['.type'];
	if (type === 'job' && r.action !== 'webhook') return;
	for (const [key, [min, max]] of Object.entries(limits[type] || {})) {
		if (key === 'header_timeout' && r.action !== 'proxy') continue;
		if (type === 'ddns' && r.provider !== 'callback' && key in requestLimits) continue;
		const v = r[key];
		if (v && (!/^\d+$/.test(v) || +v < min || +v > max)) throw new TypeError(r['.name'] + ' · ' + key + ' 须为 ' + min + ' 至 ' + max + ' 的整数');
	}
}

function optional(s, key, label, hint, widget = form.Value) {
    const o = field(s, widget, key, label, hint);
    o.rmempty = true;
    return o;
}

function optionalNumber(s, key, label, hint) {
	const [min, max] = limits[s.sectiontype][key];
	const o = value(s, key, label, null, hint);
	o.rmempty = true;
	o.validate = (id, v) => !v || /^\d+$/.test(v) && +v >= min && +v <= max || '请填写 ' + min + ' 至 ' + max + ' 的整数';
	return o;
}

function validTTL(v) {
	return !v || /^\d+$/.test(v) && (+v === 1 || +v >= 60 && +v <= 86400);
}

function select(s, key, label, choices, hint) {
	const o = field(s, form.ListValue, key, label, hint);
	for (const [k, v] of Object.entries(choices))
		o.value(k, v);
	o.default = Object.keys(choices)[0];
	return o;
}

// A checked row in the parent grid is still a draft until the page is saved.
function editedRows(map) {
	const flags = new Map((map.parent || map).children.map(s => [s.sectiontype, s.children.find(o => o.option === 'enabled')]));
	return uci.sections('qingdu').map(row => {
		const option = flags.get(webAccess(row) ? 'web_access' : row['.type']);
		const widget = option?.getUIElement(row['.name']);
		return widget ? { ...row, enabled: widget.getValue() } : row;
	});
}

function usableFilter(row) {
	return row.mode !== 'observe' && !!((row.allow || '').trim() || (row.deny || '').trim());
}

function reference(s, key, label, type, empty, filter, matches) {
	const types = [].concat(type);
	const o = field(s, form.ListValue, key, label);
	o.rmempty = !!empty;
	// Read sections on each modal open so newly saved rows are selectable immediately.
	o.load = function(id) {
		const selected = uci.get('qingdu', id, this.ucioption || key);
		this.keylist = [];
		this.vallist = [];
		this.value('', empty || '请选择已启用的规则');
		this.references = new Map();
		for (const entry of this.section.draftRows || uci.sections('qingdu')) {
			const name = entry['.name'];
			if (!types.includes(entry['.type']) || name === id || entry.enabled !== '1' || (filter && !filter(entry))) continue;
			this.references.set(name, entry);
			const family = ['stun', 'forward', 'web_access'].includes(entry['.type']) ? ' · ' + families[familyOf(entry)] + ' ' + (entry.proto || 'tcp').toUpperCase() : '';
			const scope = ['forward', 'web_access'].includes(entry['.type']) ? ' · ' + forwardPurpose(entry) : '';
			const dns = entry['.type'] === 'ddns' ? ' · DDNS · ' + entry.host : '';
			this.value(name, name + family + scope + dns + (entry['.type'] === 'cert' ? ' · 证书' : ''));
		}
		if (selected && !this.references.has(selected)) {
			const entry = uci.get('qingdu', selected);
			// Two DDNS selectors share the UCI key, but never each other's values.
			if (this.ucioption && entry && !types.includes(entry['.type'])) return '';
			this.value(selected, selected + (entry ? entry.enabled === '1' ? '（不适用）' : '（已停用）' : '（已删除）'));
		}
		return selected;
	};
	o.validate = function(id, v) {
		if (!v) return !!empty || '请选择已启用的规则';
		const entry = this.references.get(v);
		return entry && (!matches || matches(entry, this.section.formvalue(id))) || '请重新选择适用的已启用规则';
	};
	if (matches) {
		o.checkDepends = function(id) {
			const active = form.ListValue.prototype.checkDepends.call(this, id);
			const select = this.map.findElement('data-field', this.cbid(id))?.querySelector('select');
			if (!active || !select) return active;
			const row = this.section.formvalue(id);
			const context = [row.source, row.action, row.schedule, row.family, row.nat46, row._target_ipv6].join('|');
			for (const item of select.options) {
				if (!item.value) continue;
				const entry = this.references.get(item.value);
				const applicable = entry && matches(entry, row);
				item.hidden = item.disabled = !applicable;
				if (item.selected && !applicable && this.filterContext != null && this.filterContext !== context) select.value = '';
			}
			this.filterContext = context;
			return active;
		};
	}
	return o;
}

function domain(s, wildcard) {
	const o = value(s, 'host', wildcard ? '要签发的域名' : '要更新的域名', wildcard ? '*.example.com' : 'nas.example.com', '填完整域名，例如 nas.example.com。');
	o.validate = function(id, v) {
		const row = this.section.formvalue(id);
		if (!wildcard) return validHost(v, ['static', 'stun_txt'].includes(row.source)) || '请填写小写域名';
		if (row.challenge === 'http') return validHTTPHosts(v);
		return validACMEHosts(v, row.domain) || '请填写单个域名、根域与泛域名，或填写主域名后合签同一区域的名称';
	};
	return o;
}

function zone(s) {
	const o = optional(s, 'zone', '手动指定 Cloudflare 区域 ID', '留空按域名自动查找，API Token 须有 Zone Read 和 DNS Edit 权限。已有区域 ID 可继续使用。');
	o.retain = true;
	o.validate = (id, v) => !v || /^[0-9a-f]{32}$/i.test(v) || '请填写 32 位十六进制区域 ID';
	return o;
}

function validCredential(v, multiline = false) {
	return !!v?.trim() && !/\0/.test(v) && (multiline || !/[\r\n]/.test(v)) && new TextEncoder().encode(v.trim()).length <= 4096;
}

function credentialInput(s, key, label, hint, options = {}) {
	const o = optional(s, key, label, hint, options.multiline ? form.TextValue : form.Value);
	const check = options.validate || (v => validCredential(v, !!options.multiline));
	const error = options.error || (options.multiline ? '请输入有效凭据，最多 4096 字节' : '请输入有效的单行凭据，最多 4096 字节');
	o.password = true;
	o.validate = function(id, v) {
		return !v || v === savedCredential && !!this.cfgvalue(id) || check(v) || error;
	};
	o.renderWidget = function(id, index, name) {
		const widget = options.multiline ? form.TextValue : form.Value;
		const node = widget.prototype.renderWidget.call(this, id, index, name ? savedCredential : '');
		const input = node.querySelector('input, textarea');
		let toggle = node.querySelector('button');
		if (!toggle) {
			toggle = E('button', { class: 'cbi-button cbi-button-neutral', type: 'button' }, '显示');
			node.appendChild(toggle);
		}
		const textarea = input?.tagName === 'TEXTAREA';
		const setVisible = visible => {
			if (textarea) input.style.webkitTextSecurity = visible ? 'none' : 'disc';
			else input.type = visible ? 'text' : 'password';
			toggle.textContent = visible ? '隐藏' : '显示';
		};
		setVisible(false);
		input.autocomplete = 'off';
		input.placeholder = name ? '已保存，输入新值可替换' : '';
		toggle.type = 'button';
		toggle.disabled = !!this.map.readonly;
		toggle.title = toggle.ariaLabel = '显示或隐藏凭据';
		let revealed;
		toggle.addEventListener('click', async event => {
			event.stopImmediatePropagation();
			event.preventDefault();
			const visible = textarea ? input.style.webkitTextSecurity === 'none' : input.type === 'text';
			if (visible) {
				setVisible(false);
				if (input.value === revealed) input.value = savedCredential;
				return;
			}
			if (name && input.value === savedCredential) {
				toggle.disabled = true;
				try {
					const reply = await revealCredential(name);
					if (typeof reply.value !== 'string') throw new Error(reply.error || '无法读取凭据');
					if (!node.isConnected || input.value !== savedCredential) return;
					input.value = revealed = reply.value;
				} catch (err) {
					ui.addNotification(null, E('p', {}, err.message));
					return;
				} finally {
					toggle.disabled = false;
				}
			}
			setVisible(true);
		}, true);
		this.currentSecret = () => revealed;
		return node;
	};
	o.write = async function(id, v) {
		const raw = typeof v === 'string' ? v : '';
		if (this.cfgvalue(id) && (raw === savedCredential || raw === this.currentSecret?.())) return;
		if (!raw.trim()) return form.Value.prototype.write.call(this, id, '');
		let reply;
		try {
			reply = await storeCredential(raw.trim(), options.multiline ? key : '');
			if (!namePattern.test(reply.name || '')) throw new Error(reply.error || '无法保存凭据');
		} catch (err) {
			ui.addNotification(null, E('p', {}, err.message));
			throw err;
		}
		return form.Value.prototype.write.call(this, id, reply.name);
	};
	return o;
}

function secret(s) {
	return credentialInput(s, 'secret', 'API 令牌或密码', '直接粘贴凭据，右侧按钮可显示原文。已保存的凭据可继续使用。');
}

function addInterfaceChoices(option, interfaces, showAddresses = false) {
	for (const item of interfaces) {
		if (!namePattern.test(item.interface || '')) continue;
		const ips = showAddresses ? [...(item['ipv4-address'] || []), ...(item['ipv6-address'] || []),
			...(item['ipv6-prefix-assignment'] || []).map(p => p['local-address'])] : [];
		option.value(item.interface, [item.interface, item.l3_device, ...ips.map(ip => ip?.address)].filter(Boolean).join(' · '));
	}
}

function deviceGroups(hints, interfaces = []) {
	const groups = new Map();
	const wan = uci.get('qingdu', 'main', 'wan') || 'wan';
	const wan6 = uci.get('qingdu', 'main', 'wan6') || 'wan6';
	const networks = new Set(interfaces.filter(item => item.up !== false && ![wan, wan6].includes(item.interface))
		.flatMap(item => [...(item['ipv6-address'] || []), ...(item['ipv6-prefix-assignment'] || [])
			.filter(prefix => prefix.preferred !== 0 && prefix.valid !== 0).map(prefix => ({ ...prefix['local-address'], mask: prefix['local-address']?.mask || prefix.mask }))])
		.filter(item => item?.address && item.preferred !== 0 && item.valid !== 0 && item.mask > 0 && item.mask <= 64 && /^[23]/.test(item.address) && ipv6Words(item.address).length === 8)
		.map(item => ipv6Words(item.address).slice(0, 4).join(':')));
	for (const [rawMAC, data] of Object.entries(hints)) {
		const mac = rawMAC.toLowerCase();
		if (validDdnsTarget('mac6', mac) !== true) continue;
		const group = groups.get(mac) || { mac, name: data.name, v4: [], v6: [] };
		group.name ||= data.name;
		group.v4 = [...new Set([...group.v4, ...L.toArray(data.ipaddrs || data.ipv4)])]
			.filter(ip => validTarget(ip, 'ipv4', 'tcp', '0', false) === true);
		group.v6 = [...new Set([...group.v6, ...L.toArray(data.ip6addrs || data.ipv6).map(ipv6).filter(Boolean)])]
			.filter(ip => !/^[23]/.test(ip) || !interfaces.length || networks.has(ipv6Words(ip).slice(0, 4).join(':')));
		group.label = [group.name, group.v4[0], mac].filter(Boolean).join(' · ');
		groups.set(mac, group);
	}
	return Array.from(groups.values()).sort((a, b) => a.label.localeCompare(b.label));
}

function ipv6Words(address) {
	const normalized = ipv6(address);
	if (!normalized) return [];
	const [left, right] = normalized.split('::');
	const front = left.split(':').filter(Boolean), back = right?.split(':').filter(Boolean) || [];
	return (right == null ? front : [...front, ...Array(8 - front.length - back.length).fill('0'), ...back])
		.map(word => parseInt(word, 16).toString(16));
}

function hostSuffix(address) {
	const words = ipv6Words(address);
	if (!words.length) return null;
	const suffix = ipv6('::' + words.slice(-4).join(':'));
	return validDdnsTarget('host6', suffix) === true ? suffix : null;
}

function hostChoices(option, groups, mode) {
	for (const { mac, label, v4, v6 } of groups) {
		if (mode === 'mac') {
			const count = v6.filter(ip => /^[23]/.test(ip)).length;
			option.value(mac, label + (count ? ' · 已记录 ' + count + ' 个公网 IPv6' : ''));
		} else if (mode === 'suffix') {
			const suffixes = new Set(v6.filter(ip => /^[23]/.test(ip)).map(hostSuffix).filter(Boolean));
			for (const suffix of suffixes) option.value(suffix, (option.section.sectiontype === 'forward' ? 'IPv6 放行 · ' : '') + label + ' · ' + suffix);
		} else {
			for (const address of mode === 'ipv4' ? v4 : v6.filter(ip => /^[23]|^f[cd]/.test(ip)))
				option.value(address, label + ' · ' + address);
		}
	}
}

function routeTargetFamily(rule) {
	const family = familyOf(rule);
	return rule.nat46 === '1' ? (family === 'ipv4' ? 'ipv6' : 'ipv4') : family;
}

function manualActions(map, id, kind, actions) {
	const box = E('div', { 'data-manual': id });
	if (!map.readonly) {
		for (const [action, label] of actions) {
			const btn = E('button', { 'class': 'btn cbi-button cbi-button-action', 'type': 'button', 'disabled': 'disabled' }, label);
			btn.addEventListener('click', ui.createHandlerFn(map, async () => {
				try {
					const changes = await uci.changes();
					if (changes.qingdu?.length) throw new Error('请先保存并应用轻渡配置');
					if (action === 'webhook' && !window.confirm('使用已应用的配置向目标发送一次真实请求？')) return;
					if (kind === 'cert' && uci.get('qingdu', id, 'mode') === 'acme' &&
						!window.confirm('立即为 ' + id + ' 提交 ACME 订单？会跳过续期窗口并使用签发额度。')) return;
					const result = await fs.exec('/usr/sbin/qingdu', [kind, action, id]);
					if (result.code !== 0) throw new Error(result.stderr || '请检查服务和规则状态');
					setText(box.querySelector('small'), '已提交，等待结果');
					const root = box.closest('#qd-view');
					if (root) updateStatus(root, await loadStatus());
				} catch (err) {
					ui.addNotification(null, E('p', {}, label + '失败 · ' + err.message));
				}
			}));
			box.appendChild(btn);
		}
	}
	box.appendChild(E('small'));
	if (kind === 'test' || kind === 'dns') box.appendChild(E('details', { hidden: true }, [E('summary', {}, '最近记录'), E('div', { style: 'white-space: pre-line' })]));
	return box;
}

const providers = {
	cloudflare: 'Cloudflare', alidns: '阿里云 DNS', aliesa: '阿里云 ESA', baiducloud: '百度智能云 DNS',
	dnspod: '腾讯云 DNSPod V3（SecretId）', dnspodcn: 'DNSPod 国内版（令牌 ID）', dnspodcom: 'DNSPod 国际版（令牌 ID）',
	edgeone: '腾讯云 EdgeOne', huaweicloud: '华为云 DNS', jdcloud: '京东云 DNS', volcengine: '火山引擎 DNS',
	west: '西部数码', dnsla: 'DNS.LA', dnshe: 'DNSHE（API 密钥）', dnshe_token: 'DNSHE（单记录令牌）', desec: 'deSEC', duckdns: 'DuckDNS',
	dynadot: 'Dynadot', dynv6: 'dynv6', freemyip: 'FreeMyIP', godaddy: 'GoDaddy', namecom: 'Name.com',
	namesilo: 'NameSilo', porkbun: 'Porkbun', spaceship: 'Spaceship', vercel: 'Vercel',
	pubyun: 'PubYun', noip: 'No-IP', dynu: 'Dynu', dyndns: 'DynDNS2', callback: '自定义 HTTP API', script: '预装服务商脚本'
};
const defaultLines = {
	alidns: 'default', baiducloud: 'default', dnspod: '默认', 'tencentcloudV3': '默认', dnspodcn: '默认', dnspodcom: 'default',
	edgeone: 'Default', huaweicloud: 'default_view', jdcloud: '-1', volcengine: 'default', west: '0', dnsla: '0', dnshe: 'default'
};
const lineProviders = Object.keys(defaultLines);
const zoneProviders = [...lineProviders, 'aliesa', 'desec', 'dynadot', 'godaddy', 'namecom', 'namesilo', 'porkbun', 'spaceship', 'vercel'];
const tokenProviders = ['duckdns', 'dynv6', 'freemyip', 'dnshe_token'];
const fullRecordProviders = ['cloudflare', 'alidns', 'dnspod', 'tencentcloudV3', 'script'];
function supportsTXT(provider) {
	return fullRecordProviders.includes(provider) || zoneProviders.includes(provider) && !['desec', 'godaddy', 'dynadot'].includes(provider);
}

function dnsTarget(r) {
	const provider = r.provider === 'tencentcloudV3' ? 'dnspod' : r.provider;
	const line = defaultLines[provider] ? r.line || defaultLines[provider] : '';
	return JSON.stringify([provider, r.host, recordType(r), r.secret, zoneProviders.includes(provider) ? r.domain : '',
		provider === 'jdcloud' ? Number(line) : line, ['dyndns', 'noip', 'dynu', 'pubyun'].includes(provider) ? r.user : '',
		provider === 'dyndns' ? r.endpoint : '']);
}

function dnsProviderError(r) {
	if (r.provider === 'script' && (!namePattern.test(r.provider_script || '') || r.secret && !namePattern.test(r.secret)))
		return '请检查服务商脚本及凭据';
	if (['stun_txt', 'static'].includes(r.source) && !supportsTXT(r.provider)) return '请选择支持 TXT 的 DNS 服务商';
	if (r.source === 'static' && !fullRecordProviders.includes(r.provider) && r.record_type !== 'TXT') return '该服务商的固定记录仅支持 TXT';
	if (r.provider === 'dnshe_token' && r.ttl) return 'DNSHE 由服务商管理 TTL';
	if (zoneProviders.includes(r.provider)) {
		if (!validHost(r.domain || '') || !(r.host === r.domain || r.host?.endsWith('.' + r.domain))) return '记录不属于指定主域名';
		if (r.ttl && (!/^\d+$/.test(r.ttl) || +r.ttl < 1 || +r.ttl > 86400)) return 'TTL 须为 1～86400 秒';
		if (r.line && (!lineProviders.includes(r.provider) || /[\r\n\t]/.test(r.line) || new TextEncoder().encode(r.line).length > 128)) return '请检查解析线路';
		if (r.provider === 'jdcloud' && r.line && (!/^(?:-1|\d+)$/.test(r.line) || +r.line > 2147483647)) return '京东云线路请填数字 ID';
		if (r.provider === 'west' && /[^\x00-\x7f]/.test((r.line || '') + (r.content || ''))) return '西部数码线路与 TXT 仅支持 ASCII';
	}
	if ((zoneProviders.includes(r.provider) || tokenProviders.includes(r.provider)) && !namePattern.test(r.secret || '')) return '请填写凭据';
	if (r.provider === 'duckdns' && !r.host?.endsWith('.duckdns.org')) return '请使用 duckdns.org 子域名';
}

function ddns(map, interfaces = [], devices = {}, groups = []) {
	const s = grid(map, 'ddns', '动态域名', '同一域名可分别发布 IPv6 地址（AAAA）和 STUN 公网地址与端口（TXT）。每条记录单独选来源。', r => {
		if (r.source === 'stun_txt' || r.source === 'stun') return r.host + ' · ' + recordType(r) + ' · STUN ' + r.mapping;
		if (r.source === 'forward6') {
			const entry = uci.get('qingdu', r.mapping);
			const kind = entry && (webAccess(entry) || entry.target === 'web') ? 'Web 入口' : 'IPv6 放行';
			return r.host + ' · AAAA · ' + kind + ' ' + r.mapping;
		}
		if (r.source === 'host6') return r.host + ' · AAAA · ' + r.lookup + ' · ' + r.target;
		if (r.source === 'odhcpd6') return r.host + ' · AAAA · DHCPv6 · ' + r.lookup;
		if (r.source === 'mac6') {
			const host = groups.find(item => item.mac === r.target?.toLowerCase());
			return r.host + ' · AAAA · 内网设备 ' + (host?.name || host?.v4[0] || r.target || '') + ' · ' + r.lookup;
		}
		if (['interface4', 'interface6'].includes(r.source)) return r.host + ' · ' + recordType(r) + ' · ' + r.lookup;
		if (['script4', 'script6'].includes(r.source)) return r.host + ' · ' + recordType(r) + ' · 脚本 ' + r.script;
		return r.host + ' · ' + recordType(r) + ' · ' + providers[r.provider];
	});
	const manual = s.option(form.DummyValue, '_manual', '已生效规则操作');
	manual.modalonly = false;
	manual.textvalue = id => manualActions(map, id, 'dns', [['preview', '试跑取址'], ['sync', '立即同步']]);
	domain(s);
	const provider = select(s, 'provider', 'DNS 服务商', providers, '选择托管这个域名解析记录的平台。');
	if (uci.sections('qingdu', 'ddns').some(r => r.provider === 'tencentcloudV3'))
		provider.value('tencentcloudV3', providers.dnspod + ' · tencentcloudV3');
	zone(s).depends('provider', 'cloudflare');
	const record = value(s, 'record_id', 'Cloudflare 记录 ID', '', '同名同类型有多个地址时，填写要更新的那条记录 ID。固定记录必须填写。自动管理单个地址时留空。');
	record.rmempty = true;
	record.depends({ provider: 'cloudflare', source: /^(?!stun_txt$).+/ });
	record.validate = (id, v) => !v || /^[a-f0-9]{32}$/i.test(v) || '请填写 32 位十六进制记录 ID';
	const ttl = value(s, 'ttl', 'TTL（秒）', '', 'Cloudflare 留空沿用原值，1 为自动，手动 60～86400。其余服务商默认 600，deSEC 默认 3600，最低值由服务商决定。');
	ttl.rmempty = true;
	ttl.depends('provider', 'cloudflare');
	ttl.validate = function(id, v) {
		if (this.section.formvalue(id, 'provider') === 'cloudflare') return validTTL(v) || '请填写 1 或 60～86400';
		return !v || /^\d+$/.test(v) && +v >= 1 && +v <= 86400 || '请填写 1～86400';
	};
	const proxied = field(s, form.ListValue, 'proxied', 'Cloudflare 代理');
	proxied.value('', '沿用已有设置，新建仅 DNS');
	proxied.value('0', '仅 DNS');
	proxied.value('1', '开启代理（自动 TTL）');
	proxied.rmempty = true;
	proxied.depends({ provider: 'cloudflare', source: /^(?!stun_txt$|static$).+/ });
	const endpoint = value(s, 'endpoint', '更新地址', 'https://example.com/nic/update', '自定义 API 可用 {host}、{type}、{value}、{rule}、{secret}，主机名固定。');
	endpoint.depends('provider', 'dyndns');
	endpoint.depends('provider', 'callback');
	endpoint.validate = function(id, v) {
		const row = this.section.formvalue(id);
		return row.provider === 'callback' ? validWebhook({ ...row, endpoint: v }, true) : validURL(v, true);
	};
	requestOptions(s, 'provider', 'callback');
	const user = value(s, 'user', '用户名');
	const credential = secret(s);
	credential.description += ' Cloudflare 填 API Token，或 账号邮箱:Global API Key。其他服务商按其要求填令牌、密码或 ID:密钥。';
	const domainName = value(s, 'domain', '主域名', 'example.com', '填写服务商托管的完整区域名。根记录的域名与主域名相同。');
	domainName.rmempty = credential.rmempty = true;
	domainName.validate = function(id, v) {
		if (this.section.formvalue(id, 'provider') === 'script') return !v || validHost(v) || '请填写小写主域名';
		const host = this.section.formvalue(id, 'host') || '';
		return validHost(v || '') && (host === v || host.endsWith('.' + v)) || '请填写该记录所属的主域名';
	};
	credential.validate = function(id, v) {
		return !v && this.section.formvalue(id, 'provider') === 'script' || validCredential(v) || '请填写 DNS 服务商凭据';
	};
	credential.description += ' 预装脚本的凭据和主域名可留空。';
	const line = optional(s, 'line', '解析线路', '留空使用默认线路。京东云填数字 ID，DNS.LA 填 lineId，EdgeOne 填 Location，DNSPod 填线路名称。');
	for (const key of [...zoneProviders, 'script']) {
		domainName.depends('provider', key);
		ttl.depends('provider', key);
		credential.depends('provider', key);
	}
	for (const key of [...lineProviders, 'script']) line.depends('provider', key);
	for (const key of tokenProviders) credential.depends('provider', key);
	namedValue(s, 'provider_script', '服务商脚本名', '', '在 /etc/qingdu/providers/ 预装。标准输入为 JSON，含 host、type、value、domain、ttl、line、secret_file。退出码非零为失败，15 秒超时。').depends('provider', 'script');
    const multi = field(s, form.Flag, 'multi', '同步全部匹配的公网地址', '最多 16 条。只清理带本规则标记的记录。请清空记录 ID 并关闭单值回查。');
    for (const source of ['interface4','interface6']) multi.depends({provider:'cloudflare', source});
    select(s,'record_type','固定记录类型',Object.fromEntries(['TXT','CNAME','NS','MX','CAA','SRV','HTTPS','SVCB'].map(k => [k,k]))).depends('source','static');
    value(s,'content','固定内容','','Cloudflare 固定记录需要已有记录 ID。MX 填优先级和域名，SRV、CAA、HTTPS、SVCB 填 data JSON。').depends('source','static');
	credential.depends('provider', 'cloudflare');
	for (const provider of ['dyndns', 'noip', 'dynu','pubyun']) {
		user.depends('provider', provider);
		credential.depends('provider', provider);
	}
	const apiSecret = credentialInput(s, 'api_secret', '自定义 API 凭据', '使用 {secret} 时，直接输入令牌或密码。');
	apiSecret.depends('provider', 'callback');
	const source = select(s, 'source', '记录来源', { wan: '路由器外网 IPv4（WAN）', wan6: '路由器外网 IPv6（WAN6）',
		mac6: '内网设备 IPv6（按 MAC）',
		host6: '内网主机 IPv6（固定后缀）', odhcpd6: '内网主机 IPv6（DHCPv6 租约）',
		interface4: '路由器指定接口的 IPv4', interface6: '路由器指定接口的 IPv6',
		forward6: '复用 IPv6 放行或 Web 入口的地址',
		script4: '脚本获取 IPv4', script6: '脚本获取 IPv6', stun: 'STUN 公网 IP（A 或 AAAA）',
		stun_txt: 'STUN 公网 IP 和端口（TXT）', static: '固定记录',
		https4: 'HTTPS 查询 IPv4', https6: 'HTTPS 查询 IPv6' }, '发布内网设备的 IPv6，可按 MAC 直接选设备。有多个公网地址时可指定固定后缀。');
	source.validate = function(id, v) {
		return !['stun_txt', 'static'].includes(v) || supportsTXT(this.section.formvalue(id, 'provider')) || '请选择支持 TXT 的 DNS 服务商';
	};
	const forward = reference(s, '_forward6', 'IPv6 放行或 Web 入口', ['forward', 'web_access'], null, usableForward6);
	forward.description = '主机放行发布目标设备的 IPv6，Web 入口发布路由器的 IPv6。等待防火墙同步成功后更新。';
	forward.depends('source', 'forward6');
	const mapping = reference(s, 'mapping', 'STUN 映射', 'stun');
	forward.ucioption = mapping.ucioption = 'mapping';
	mapping.description = '选提供公网地址的 STUN 规则。轻渡手机模块读取 IPv4 TCP 映射的 TXT 记录。';
	mapping.depends('source', 'stun');
	mapping.depends('source', 'stun_txt');
	const lan = value(s, '_lan_lookup', '设备所在的内网接口', 'lan', '通常选 lan。轻渡只在该网络的当前 IPv6 前缀内查找设备。');
	const uplinks = [uci.get('qingdu', 'main', 'wan') || 'wan', uci.get('qingdu', 'main', 'wan6') || 'wan6', 'loopback'];
	const lans = interfaces.filter(item => !uplinks.includes(item.interface));
	addInterfaceChoices(lan, lans);
	for (const src of lanSources) lan.depends('source', src);
	lan.load = id => lanSources.includes(uci.get('qingdu', id, 'source')) ? uci.get('qingdu', id, 'lookup') :
		(lans.some(item => item.interface === 'lan') ? 'lan' : '');
	lan.forcewrite = true;
	lan.validate = function(id, v) { return validDdnsInterface(this.section.formvalue(id, 'source'), v); };
	const lookup = value(s, 'lookup', '路由器取址接口', '', '读取路由器自己在这个接口上的地址。');
	addInterfaceChoices(lookup, interfaces, true);
	for (const src of ['interface4', 'interface6']) lookup.depends('source', src);
	const lookupURL = value(s, '_lookup_url', '查询公网 IP 的网址', 'https://example.com/ip', '返回纯文本 IP 的 HTTPS 地址，最多五个，用空格分隔。');
	lan.ucioption = lookupURL.ucioption = lookup.ucioption = 'lookup';
	lookupURL.load = id => ['https4', 'https6'].includes(uci.get('qingdu', id, 'source')) ? uci.get('qingdu', id, 'lookup') : '';
	lookupURL.depends('source', 'https4');
	lookupURL.depends('source', 'https6');
	lookupURL.validate = (id, v) => validLookupURLs(v);
	const match = value(s, '_match', '网卡地址筛选', '', '填 2 取第二个公网地址，^2408 匹配开头，*24 匹配末尾，也可填 Go 正则。@unique 要求唯一，@min 或 @max 按数值选最小或最大。');
	match.depends('source', 'interface4');
	match.depends('source', 'interface6');
	match.rmempty = true;
	match.validate = (id, v) => !v || validAddressFilter(v);
	match.description += ' @online 逐个绑定公网地址，取首个回显一致的地址。';
	const online = value(s, 'online_url', '联网检测地址', '', '返回纯文本 IP 的 HTTPS 地址。最多检测五个候选，每个最多 2 秒。');
	for (const src of ['interface4', 'interface6']) online.depends({ source: src, _match: '@online' });
	online.validate = (id, v) => validURL(v, true);
	// Keep the interface and optional filter in a single UCI lookup value.
	const readLookup = id => ['interface4', 'interface6'].includes(uci.get('qingdu', id, 'source')) ?
		(uci.get('qingdu', id, 'lookup') || '').split(' | ') : [''];
	match.load = id => readLookup(id).slice(1).join(' | ');
	match.write = match.remove = () => {};
	lookup.load = id => readLookup(id)[0];
	lookup.forcewrite = true;
	lookup.write = function(id, v) {
		const filter = this.section.formvalue(id, '_match');
		const raw = filter ? v + ' | ' + filter : v;
		if (uci.get('qingdu', id, 'lookup') !== raw) return form.Value.prototype.write.call(this, id, raw);
	};
	lookup.validate = function(id, v) {
		return namePattern.test(v || '') || '请填写取址逻辑接口名';
	};
	const target = value(s, '_target_lease', '选择 DHCPv6 租约', '', '可从已发现的租约中选设备，也可手填客户端 DUID。');
	const suffix = value(s, '_target_suffix', '选择内网设备或填写 IPv6 后缀', '', '列表从内网设备已记录的公网 IPv6 提取后缀。多个候选时选择服务使用的稳定后缀，也可手填，例如 ::42。');
	const mac = value(s, '_target_mac', '内网设备', '选择设备或填写 MAC', '按网卡 MAC 查邻居表中的公网 IPv6。地址不唯一时保留原记录。外网访问端口在防火墙单独放行。');
	for (const [option, source] of [[target, 'odhcpd6'], [suffix, 'host6'], [mac, 'mac6']]) {
		option.ucioption = 'target';
		option.load = id => uci.get('qingdu', id, 'source') === source ? uci.get('qingdu', id, 'target') : '';
		option.depends('source', source);
		option.validate = (id, v) => validDdnsTarget(source, v);
	}
	hostChoices(suffix, groups, 'suffix');
	hostChoices(mac, groups, 'mac');
	for (const [device, data] of Object.entries(devices)) {
		for (const lease of data.leases || []) {
			if (!lease.flags?.includes('bound') || !lease.valid || validDdnsTarget('odhcpd6', lease.duid) !== true) continue;
			const addresses = (lease['ipv6-addr'] || []).filter(a => a['preferred-lifetime'] && a['valid-lifetime']);
			target.value(lease.duid, [device, lease.hostname, lease.duid, ...addresses.map(a => a.address)].filter(Boolean).join(' · '));
		}
	}
    optional(s,'lease_file','dnsmasq 租约文件名','可选，读取 /etc/qingdu/leases/ 下的五列租约文件。').depends('source','odhcpd6');
	const script = namedValue(s, 'script', '取址脚本文件名', 'get_ip', '在 /etc/qingdu/lookup/ 中放置 root 持有、权限 700 的脚本。5 秒内只输出一个对应地址族的公网 IP。');
	script.depends('source', 'script4');
	script.depends('source', 'script6');
	const interval = number(s, 'interval', '多久检查一次（秒）', 300, 30, 86400, '默认 300 秒。指定接口、内网主机或 IPv6 放行最短 30 秒，其他来源最短 60 秒。STUN 映射变化可提前触发更新。');
	optionalNumber(s, 'force_interval', '强制复核间隔（秒）', '默认 86400 秒。到期后即使地址相同也联系服务商复核。');
	optionalNumber(s, 'first_delay', '首次检查延迟（秒）', '默认立即检查，手动同步可跳过等待。');
	field(s, form.Flag, 'compare_dns', '解析回查', '直连 A 或 AAAA 缓存命中时查询系统 DNS，缺少当前地址则提前向服务商复核。请先关闭记录代理。').depends({ source: /^(?!stun_txt$|static$).+/ });
	interval.validate = function(id, v) {
		return validDdnsInterval(this.section.formvalue(id, 'source'), v);
	};
	modalTabs(s, 'host source mapping _forward6 lookup _lan_lookup _lookup_url _target_suffix _target_lease _target_mac script record_type content provider domain user secret endpoint api_secret provider_script',
		['sync', '更新选项', 'interval active_hours force_interval first_delay ttl proxied record_id line compare_dns multi _match online_url lease_file']);
}

function listensOn(site, access) {
	return site['.type'] === 'site' && !site.mapping && +site.port === +access.port && sameFamily(familyOf(site), familyOf(access));
}

function activeWebEntries(rows) {
	const sites = rows.filter(r => r['.type'] === 'site' && r.enabled === '1');
	return new Set(rows.filter(r => webAccess(r) && r.enabled === '1' && sites.some(site => listensOn(site, r))).map(r => r['.name']));
}

function closingWebEntries(previous) {
	const rows = uci.sections('qingdu').filter(r => r.enabled === '1');
	const active = activeWebEntries(rows);
	const closing = new Set();
	for (const row of rows) {
		const name = row['.name'];
		if (!webAccess(row) || !previous.has(name) || active.has(name)) continue;
		const users = rows.filter(r => r.mapping === name).map(r => r['.name']);
		if (users.length) throw new TypeError(name + ' · 该端口的最后一个站点已停用或移走。请先调整或停用引用此入口的规则 ' + users.join('、'));
		closing.add(name);
	}
	return closing;
}

function webAccessLabel(site, rows) {
	const open = rows.filter(r => webAccess(r) && r.enabled === '1' && listensOn(site, r));
	return open.length ? '已启用外网入口 ' + open.map(r => families[familyOf(r)]).join('、') : '未启用同端口外网入口';
}

function enableWebAccess(family, port, lookup) {
	const matching = uci.sections('qingdu').filter(r => webAccess(r) && familyOf(r) === family && +r.port === +port);
	if (matching.some(r => r.enabled === '1')) return;
	const saved = matching[0];
	if (saved) {
		uci.set('qingdu', saved['.name'], 'enabled', '1');
		return;
	}
	const base = 'web' + family.slice(-1) + '_' + Number(port);
	let id = base;
	for (let i = 2; uci.get('qingdu', id); i++) id = base + '_' + i;
	uci.add('qingdu', 'web_access', id);
	uci.set('qingdu', id, 'family', family);
	uci.set('qingdu', id, 'port', String(port));
	uci.set('qingdu', id, 'enabled', '1');
	if (family === 'ipv6' && lookup) uci.set('qingdu', id, 'lookup', lookup);
}

function webAccessGrid(map, interfaces) {
	const s = grid(map, 'web_access', '外网访问', '同一地址族和端口由所有站点共用。停用、移走或删除最后一个站点时，保存页面会一起关闭原入口。', r => {
		const sites = uci.sections('qingdu', 'site').filter(site => listensOn(site, r));
		const names = sites.map(site => site['.name'] + (site.enabled === '1' ? '' : '（已停用）'));
		return families[familyOf(r)] + ' · TCP ' + r.port + ' · ' + (names.join('、') || '暂无站点');
	});
	s.hidetitle = false;
	// Keep existing IDs and references, including legacy same-port web6 rules.
	s.cfgsections = () => uci.sections('qingdu').filter(webAccess).map(r => r['.name']);
	s.renderSectionAdd = () => E('div');
	const lookup = optional(s, 'lookup', 'IPv6 取址接口', '用路由器在该接口上的 IPv6 接收网页请求。留空使用默认 WAN6。');
	addInterfaceChoices(lookup, interfaces);
	lookup.validate = (id, v) => !v || namePattern.test(v) || '请填写逻辑接口名';
	s.addModalOptions = function(modal, id) {
		if (familyOf(uci.get('qingdu', id)) === 'ipv4') modal.children = modal.children.filter(o => o.option !== 'lookup');
	};
}

function sites(map, interfaces) {
	const s = grid(map, 'site', 'Web 服务', '站点按域名处理请求。需要允许外网访问时，在站点中选择要开放的地址族。',
		r => r.mapping ? r.mapping + ' · ' + r.path : siteFamilies[familyOf(r)] + ' · ' + (r.cert ? 'https://' : 'http://') + hostPort(r.host, r.port) + ' · ' + webAccessLabel(r, uci.sections('qingdu')));
	const parent = reference(s, 'mapping', '主站点', 'site', '独立站点', r => !r.mapping);
	parent.description = '为同一域名新增 /api 等路径时，选择已有站点。';
	const path = value(s, 'path', '路径前缀', '/api', '按完整路径段选最长匹配，再按规则名匹配 ~^ 开头的 Go 正则。子规则继承主站的监听、证书、防护和日志。反代默认保留原路径，静态目录去掉前缀。');
	path.depends('mapping', /.+/);
	path.validate = function(id, v) { return validSitePath(v, this.section.formvalue(id)); };
	select(s, 'family', '监听地址族', siteFamilies, '同一地址族的同端口站点可按域名分流，须统一使用 HTTP 或 HTTPS。').depends('mapping', '');
	const host = value(s, 'host', '访问域名或 IP', 'nas.example.com', '填写用户在浏览器里访问的域名或 IP。用 IP 访问 HTTPS 时，证书需包含该 IP。');
	host.depends('mapping', '');
	host.validate = function(id, v) {
		return validSiteHost(v, this.section.formvalue(id, 'family'), this.section.formvalue(id, 'cert'));
	};
	const port = value(s, 'port', '轻渡监听端口', '8080', '轻渡在路由器上接收请求的端口。');
	port.depends('mapping', '');
	port.datatype = 'port';
	port.validate = validatePort;
	const access = select(s, '_web_access', '外网访问', { keep: '沿用端口设置', ipv4: '加开 IPv4', ipv6: '加开 IPv6', dual: '加开 IPv4 和 IPv6' },
		'新端口默认只监听。加开入口会影响共用端口的所有站点。关闭入口请在下方「外网访问」操作。');
	access.depends('mapping', '');
	access.checkDepends = function(id) {
		const active = form.ListValue.prototype.checkDepends.call(this, id);
		const select = this.map.findElement('data-field', this.cbid(id))?.querySelector('select');
		if (active && select) {
			const row = { '.type': 'site', family: this.section.formvalue(id, 'family'), port: this.section.formvalue(id, 'port') };
			const label = '沿用设置 · ' + webAccessLabel(row, this.section.draftRows);
			if (select.options[0].textContent !== label) select.options[0].textContent = label;
			for (const item of select.options) item.hidden = item.value !== 'keep' && row.family !== 'dual' && row.family !== item.value;
			if (select.selectedOptions[0]?.hidden) select.value = 'keep';
		}
		return active;
	};
	access.validate = function(id, value) {
		const family = this.section.formvalue(id, 'family');
		return value === 'keep' || family === 'dual' || value === family || '请先在监听地址族中启用对应的 IP 版本';
	};
	const lookup = optional(s, '_web_lookup', '新入口的 IPv6 取址接口', '例如 lan。留空使用默认 WAN6。已有入口的接口在下方「外网访问」修改。');
	addInterfaceChoices(lookup, interfaces);
	lookup.depends({ mapping: '', _web_access: /^(ipv6|dual)$/ });
	lookup.checkDepends = function(id) {
		const port = this.section.formvalue(id, 'port');
		return form.Value.prototype.checkDepends.call(this, id) && !this.section.draftRows.some(r => webAccess(r) && familyOf(r) === 'ipv6' && +r.port === +port);
	};
	lookup.validate = (id, v) => !v || namePattern.test(v) || '请填写逻辑接口名';
	// These controls act on a shared listener after the whole modal validates.
	access.write = access.remove = lookup.write = lookup.remove = () => {};
	select(s, 'action', '如何处理请求', { proxy: '反向代理到内网服务', redirect: '跳转到另一个网址', static: '提供静态网站', text: '返回固定文本' });
    field(s, form.TextValue, 'text', '响应文本').depends('action', 'text');
    const redirectCode = select(s, 'redirect_status', '重定向状态码', {307: '307', 301: '301', 302: '302', 303: '303', 308: '308'});
    redirectCode.default = '307';
    redirectCode.depends('action', 'redirect');
    optional(s, 'indexes', '首页文件名', '按空格分隔，默认 index.html').depends('action', 'static');
    field(s, form.Flag, 'hide_dirs', '关闭目录浏览').depends('action', 'static');
    field(s, form.Flag, 'hide_dot', '隐藏点文件并关闭目录浏览').depends('action', 'static');
    field(s, form.Flag, 'default_site', '未命中 Host 时使用此站点').depends('mapping', '');
    optional(s, 'listen_ip', '限定本机目的 IP', '仅处理发往该地址的请求，共用端口监听。').depends('mapping', '');
    optional(s, 'forbidden', '禁止路径', '按路径段匹配，空格分隔。').depends('mapping', '');
    optional(s, 'robots', 'robots.txt 内容', '', form.TextValue).depends('mapping', '');
    optional(s, 'cors_methods', '允许跨域方法', '用逗号或空格分隔。').depends('mapping', '');
    const echSecret = credentialInput(s, 'ech_secret', 'ECH 凭据', '直接粘贴两行 Base64，依次为单个 ECHConfig 与对应私钥。保存后以圆点遮挡。', {
        multiline: true,
        validate: v => validCredential(v, true) && v.trim().split(/\r?\n/).length === 2 && v.trim().split(/\r?\n/).every(line => /^[A-Za-z0-9+/=_-]+$/.test(line)),
        error: '请输入两行有效的 Base64 ECH 凭据'
    });
    echSecret.depends({mapping:'', cert:/.+/});
    select(s, 'tls_min', '最低 TLS 版本', {'1.2':'TLS 1.2','1.3':'TLS 1.3'}).depends({mapping:'',cert:/.+/});
    field(s, form.Flag, 'rewrite_location', '同上游重定向改为相对地址').depends('action', 'proxy');
    field(s,form.Flag,'grpc','gRPC 上游（HTTP/2 或 h2c）').depends('action','proxy');
    optional(s,'real_ip_header','额外来源地址头','例如 X-Client-IP').depends('action','proxy');
    optional(s,'proto_header','额外协议头','例如 X-Origin-Proto').depends('action','proxy');
    optional(s,'trusted_proxies','可信前置代理 IP 或网段','仅从这些地址接收 X-Forwarded-For，从右向左取首个非可信地址。').depends('mapping','');
    field(s, form.Flag, 'no_keepalive', '关闭上游连接复用').depends('action', 'proxy');
    optionalNumber(s, 'connect_timeout', '连接上游超时（秒）', '默认 5 秒。').depends('action', 'proxy');
    optionalNumber(s, 'cache_kib', '公开响应内存缓存（KiB）', '按地址族计，留空关闭。只缓存标为 public 且满足条件的 GET。').depends('action', 'proxy');
    optionalNumber(s, 'cache_seconds', '缓存上限（秒）', '默认 60 秒，遵从更短的上游有效期。').depends('action', 'proxy');
    optionalNumber(s, 'header_kib', '请求头大小上限（KiB）').depends('mapping', '');
    optionalNumber(s, 'ip_concurrency', '每 IP 并发上限').depends('mapping', '');
    for (const [prefix, label] of [['', '全站'], ['ip_', '每 IP'], ['stream_', '每次请求']]) {
        optionalNumber(s, prefix + 'send_kib', label + '发送上限（KiB/s）').depends('mapping', '');
        optionalNumber(s, prefix + 'receive_kib', label + '接收上限（KiB/s）').depends('mapping', '');
    }
	const upstream = value(s, 'upstream', '后端或跳转网址', 'http://192.168.50.10:8080',
		'反代时填现有内网服务的网址，包含 http:// 或 https://。多个后端用「 | 」分隔。链路本地 IPv6 例子为 http://[fe80::10%25br-lan]:8080。');
	upstream.depends('action', 'proxy');
	upstream.depends('action', 'redirect');
	upstream.validate = function(id, v) { return validUpstream(v, this.section.formvalue(id, 'action')); };
	field(s, form.Flag, 'preserve', '保留原始 Host').depends('action', 'proxy');
	const headers = field(s, form.TextValue, 'headers', '上游请求头', '每行一个，例如 X-Site: home。替换客户端同名头。主机、来源和传输控制头由网关维护。');
	headers.rows = 3;
	headers.rmempty = true;
	headers.depends('action', 'proxy');
	headers.validate = (id, v) => validProxyHeaders(v);
	const response = field(s, form.TextValue, 'response_headers', '替换上游响应头', '每行一个，例如 X-Frame-Options: SAMEORIGIN');
	response.rows = 3;
	response.rmempty = true;
	response.depends('action', 'proxy');
	response.validate = (id, v) => validProxyHeaders(v, true);
	optionalNumber(s, 'header_timeout', '等待上游响应头（秒）', '默认 30 秒。').depends('action', 'proxy');
	proxyOptions(s, 'action', 'proxy');
	optionalNumber(s, 'site_concurrency', '主站并发请求上限', '双栈和所有路径合计，包含 WebSocket，超过时返回 429。').depends('mapping', '');
	const cors = value(s, 'cors_origins', '允许跨域的来源', '', '按完整来源匹配，支持凭据和预检，空格分隔，最多 16 个。例如 https://app.example.com。');
	cors.rmempty = true;
	cors.depends('mapping', '');
	cors.validate = (id, v) => validOrigins(v);
    const login = credentialInput(s, 'basic_secret', 'Basic 认证凭据', '留空关闭。直接粘贴每行 用户名:密码，最多 32 个不同用户名。子路径留空时使用主站凭据，填写后使用独立凭据。', {
        multiline: true,
		validate: v => {
			const lines = v.trim().split(/\r?\n/);
			return validCredential(v, true) && lines.length <= 32 && lines.every(line => /^[^\r\n:]+:[^\r\n]+$/.test(line)) &&
				new Set(lines.map(line => line.split(':', 1)[0])).size === lines.length;
		},
        error: '请输入每行 用户名:密码 的 Basic 凭据，最多 32 行'
    });
	const rewrite = value(s, 'rewrite', '改写路径前缀', '/v2', '留空保留原路径。子规则用新路径替换匹配前缀，填 / 去掉前缀。主站会把新路径加在原路径前。');
	rewrite.rmempty = true;
	rewrite.depends('action', 'proxy');
	rewrite.validate = (id, v) => validProxyPath(v);
	const health = value(s, 'health_path', '健康检查路径', '/health', '留空关闭。每 30 秒直接向各上游的指定路径发送 GET，3 秒内返回 2xx 可用。最多 8 个上游，全部不可用返回 503。');
	health.rmempty = true;
	health.depends('action', 'proxy');
	health.validate = (id, v) => validProxyPath(v);
	field(s, form.Flag, 'access_log', '记录访问日志', '当前日志位于 /tmp/run/qingdu/access.log，由 root 查看。').depends('mapping', '');
	namedValue(s, 'directory', '网站目录名', 'public', '填写 /srv/qingdu/ 下的子目录名。').depends('action', 'static');
	reference(s, 'cert', 'HTTPS 证书', 'cert', '使用 HTTP').depends('mapping', '');
	reference(s, 'policy', '访问防护策略', 'waf', '关闭防护').depends('mapping', '');
	modalTabs(s, 'mapping path host port family _web_access _web_lookup action upstream directory text redirect_status cert',
		['security', '防护与日志', 'policy basic_secret access_log forbidden trusted_proxies header_kib site_concurrency ip_concurrency active_hours'],
		['proxy', '代理细调', 'preserve rewrite health_path headers response_headers connect_timeout header_timeout rewrite_location no_keepalive grpc real_ip_header proto_header outbound proxy proxy_secret']);
	const setup = s.addModalOptions;
	s.addModalOptions = function(modal, id) {
		setup(modal, id);
		const parse = modal.map.parse.bind(modal.map);
		modal.map.parse = async function() {
			await parse();
			const row = modal.formvalue(id);
			if (row.mapping || !['ipv4', 'ipv6', 'dual'].includes(row._web_access)) return;
			for (const family of Object.keys(families)) {
				if (sameFamily(family, row._web_access)) enableWebAccess(family, row.port, row._web_lookup);
			}
		};
	};
	webAccessGrid(map, interfaces);
}

function serverList(option) {
	option.load = function(id) {
		const raw = uci.get('qingdu', id, this.option) || '';
		return raw.trim().split(/\s+/).join('\n');
	};
	option.write = function(id, v) {
		return form.TextValue.prototype.write.call(this, id, v.trim().split(/\s+/).join(' '));
	};
}

function routeSummary(row) {
	const protocol = families[familyOf(row)] + ' · ' + (row.proto || '').toUpperCase();
	const stun = row['.type'] === 'stun';
	if (row.target === 'none') return protocol + ' · 仅打洞 · 本地端口 ' + row.port;
	if (direct6(row)) {
		const port = row.port === 'mapped' ? '跟随 ' + row.mapping + ' 的公网端口' : '端口 ' + row.port;
		return forwardPurpose(row) + ' · ' + (row.proto || '').toUpperCase() + ' · ' + row.lookup + ' · 主机后缀 ' + row.target + ' · ' + port;
	}
	if (!stun && row.target === 'local' && row.port === row.dest)
		return forwardPurpose(row) + ' · ' + protocol + ' · 路由器端口 ' + row.port;
	const target = row.target === 'web' ? '轻渡 Web' : row.target === 'local' ? '路由器本机' : row.target;
	const dest = row.dest === 'mapped' ? (row.mapping ? '跟随 ' + row.mapping + ' 的公网端口' : '本规则公网端口') : row.dest;
	const mode = row.rewrite_source === '1' ? ' · 源端口修改' : row.nat46 === '1' ? ' · 跨族' : '';
	const entry = stun ? protocol + ' · 本地打洞 ' : forwardPurpose(row) + ' · ' + protocol + ' · 入口 ';
	return entry + row.port + ' → ' + target + ' · ' + dest + mode;
}

function route(map, stun, interfaces = [], groups = []) {
	const s = grid(map, stun ? 'stun' : 'forward', stun ? 'STUN 穿透' : '端口转发与放行',
		stun ? '外部连接请使用「运行状态」里显示的公网 IP 和端口。' :
			'IPv6 主机放行直接访问设备。本机放行直接访问路由器。端口转发可改地址或端口。轻渡网站的外网入口在「Web 服务」管理。',
		routeSummary);
	if (!stun) {
		s.filter = id => !webAccess(uci.get('qingdu', id));
		s.modaltitle = id => {
			const row = uci.get('qingdu', id);
			return (row?.target ? forwardPurpose(row) : '端口转发与放行') + ' · ' + id;
		};
	}
	select(s, 'family', '入口地址族', families);
	field(s, form.Flag, 'nat46', '内核跨族转发', 'IPv4 入口转 IPv6，或 IPv6 入口转 IPv4。需要固件加载 nat46，后端看到路由器的内网地址。');
	select(s, 'proto', '服务协议', { tcp: 'TCP', udp: 'UDP' }, '按目标服务使用的协议选。需要 TCP 和 UDP 时，各建一条。');
	const port = value(s, 'port', stun ? '路由器 STUN 本地端口' : '外部入口端口', '15000', stun ? '轻渡发起 STUN 时占用的端口。外部实际连接的公网端口在「运行状态」查看。' : '可填固定端口或 15000-15009。IPv6 主机直连可选 mapped，用下方所选 STUN 规则的公网端口作为放行端口。');
	if (!stun) port.value('mapped', '随所选 STUN 规则变化（mapped）');
	if (stun) port.datatype = 'port';
	port.validate = validatePort;
	for (const family of Object.keys(families)) {
		const example = family === 'ipv4' ? '192.168.50.10' : stun ? 'fd00::42' : '::42';
		const target = value(s, '_target_' + family, stun ? '转到哪台设备' : '访问目标', example,
			(!stun && family === 'ipv6' ? '选「IPv6 放行」或填 ::42 等主机后缀，外网直接访问设备的原端口。' : '') +
			'端口转发可选设备或填写完整地址、域名。多个目标用空格分隔，最多四个。');
		target.ucioption = 'target';
		target.depends({ family, nat46: '0' });
		target.depends({ family: family === 'ipv4' ? 'ipv6' : 'ipv4', nat46: '1' });
		target.value('web', '轻渡 Web 服务（TCP）');
		target.value('local', '路由器本机 TCP 服务（如 EasyTier）');
		if (stun) target.value('none', '仅打洞，保活并发布映射');
		if (!stun && family === 'ipv6') hostChoices(target, groups, 'suffix');
		hostChoices(target, groups, family);
		target.validate = function(id, v) {
			const row = this.section.formvalue(id);
			return validTarget(v, row.family, row.proto, row.nat46, !stun);
		};
	}
	const localPort = value(s, '_local_port', '本机服务监听端口', '32056', stun ? '填写 EasyTier 或轻渡 Web 实际监听的端口。它与上面的 STUN 本地端口须不同。' : '填服务监听的端口。和入口相同即本机放行，端口不同则转发。轻渡 Web 的同端口放行在「Web 服务」设置。');
	const dest = value(s, 'dest', '内网服务端口', '8080', stun ? '固定端口填数字。qB 监听端口随映射变化时，选择「跟随 STUN 公网端口」，再指定端口来源。' :
		'填服务当前监听的端口，例如 443。入口是端口范围时，填同样数量的目标端口。单端口也可填 mapped 跟随 STUN 映射。');
	localPort.ucioption = dest.ucioption = 'dest';
	const remoteTarget = /^(?!(?:local|web|none)$|::).+/;
	for (const family of Object.keys(families)) {
		localPort.depends({ ['_target_' + family]: /^(?:local|web)$/ });
		dest.depends({ ['_target_' + family]: remoteTarget });
	}
	localPort.validate = (id, v) => !!portRange(v) || '请填写固定端口或连续端口范围';
	dest.value('mapped', '跟随 STUN 公网端口（mapped）');
	if (stun) {
		dest.datatype = 'or(port,"mapped")';
		localPort.datatype = 'port';
		const rewrite = field(s, form.Flag, 'rewrite_source', '源端口修改', '发出 STUN 时改用本机服务端口。例如轻渡绑定 32055，出站改成 32056，回连直接交给监听 32056 的本机服务。公网端口由上游分配。');
		rewrite.default = '0';
		for (const family of Object.keys(families)) rewrite.depends({ family, proto: 'tcp', nat46: '0', ['_target_' + family]: /^(local|web)$/ });
	}
	else dest.validate = (id, v) => v === 'mapped' || !!portRange(v) || '目标端口或范围无效';
	const mapping = reference(s, 'mapping', '端口取自哪条 STUN 规则', 'stun', stun ? '用本规则自己的公网端口' : null,
		r => r.nat46 !== '1' && !followsPort(r), (entry, row) => row.nat46 !== '1' &&
			(familyOf(row) === familyOf(entry) || !stun && row.family === 'ipv6' && row._target_ipv6?.startsWith('::')));
	mapping.description = stun ? '例如 qB 的 TCP 规则用自身公网端口，UDP 规则可以跟随 TCP。这里只决定转给 qB 的端口，UDP 有独立的公网入口，qB 不会因此对外宣告它。' :
		'IPv6 主机直连时只借用选中规则的公网端口号。入站仍按 IPv6 目标主机、协议和该端口匹配。普通转发则让内网服务端口跟随。';
	mapping.depends('dest', 'mapped');
	optionalNumber(s, 'max_connections', '连接数上限', '同族内网 DNAT 按规则限制并发，UDP 按连接跟踪条目计数。需要 nft_connlimit，缺少时暂停该规则。留空关闭。');
	optionalNumber(s, 'rate_kib', '双向合计速率上限（KiB/s）', '同族内网 DNAT 按规则限速，超额丢包。适配版 fw4 会将设有任一速率上限的新连接排除在流量卸载之外。已卸载连接需重连。留空关闭合计限制。');
	optionalNumber(s, 'rate_in_kib', '入站速率上限（KiB/s）', '按规则限制外部客户端发往后端的流量。');
	optionalNumber(s, 'rate_out_kib', '回程速率上限（KiB/s）', '按规则限制后端返回客户端的流量。');
    for (const [prefix,label] of [['ip_', '每来源 IP'],['port_', '每入口端口'],['flow_', '每连接']]) {
        for (const [key,title] of [['rate_kib','合计'],['rate_in_kib','入站'],['rate_out_kib','回程']])
            optionalNumber(s,prefix + key,label + title + '上限（KiB/s）');
        if (prefix !== 'flow_') optionalNumber(s,prefix + 'connections',label + '连接数上限');
    }
	const filter = reference(s, 'filter', '来源 IP 名单', 'waf', '关闭', usableFilter);
	filter.description = '可选「访问防护」中已启用、设为拦截且填写了允许或拒绝来源的策略。';
    field(s, form.Flag, 'access_log', '记录新连接', '同族内网 DNAT，写入系统日志，每秒最多 5 条。');
	for (const option of s.children) {
		if (!(option.option in forwardLimits) && !['access_log', 'filter'].includes(option.option)) continue;
		for (const family of Object.keys(families))
			option.depends({ family, nat46: '0', ['_target_' + family]: remoteTarget });
	}
	if (!stun) {
		mapping.depends({ _target_ipv6: /^::/, port: 'mapped' });
		const lookup = optional(s, 'lookup', '接收连接的外网接口', '留空使用默认 WAN 或 WAN6。多条宽带时可指定接口，也可填 接口名 | 地址 或 接口名 | ~正则。');
		const lan = value(s, '_lan_lookup', '设备所在的内网接口', 'lan', '通常选 lan。轻渡使用该接口的 IPv6 前缀和设备后缀拼出完整地址。');
		const web = optional(s, '_web_lookup', '路由器的 IPv6 取址接口', '留空使用 WAN6。选 lan 时接收发往路由器 LAN 公网 IPv6 的请求。');
		lookup.ucioption = lan.ucioption = web.ucioption = 'lookup';
		for (const family of Object.keys(families)) lookup.depends({ ['_target_' + family]: /^(?!web$|::).+/ });
		lan.depends({ family: 'ipv6', nat46: '0', _target_ipv6: /^::/ });
		web.depends({ family: 'ipv6', _target_ipv6: 'web' });
		const wan6 = uci.get('qingdu', 'main', 'wan6') || 'wan6';
		const wan = uci.get('qingdu', 'main', 'wan') || 'wan';
		// A matching string can mean an ingress restriction or an address
		// source. Do not copy the old meaning when changing the target type.
		for (const option of [lookup, lan, web]) {
			option.load = function(id) {
				const row = uci.get('qingdu', id) || {};
				const previous = direct6(row) ? lan : row.target === 'web' ? web : lookup;
				return option === previous ? row.lookup : null;
			};
			option.forcewrite = true;
		}
		if (wan !== 'lan' && wan6 !== 'lan' && interfaces.some(item => item.interface === 'lan')) lan.default = 'lan';
		addInterfaceChoices(lookup, interfaces);
		addInterfaceChoices(lan, interfaces.filter(item => ![wan, wan6, 'loopback'].includes(item.interface)));
		addInterfaceChoices(web, interfaces);
		lookup.validate = function(id, v) { return validStunLookup(v, this.section.formvalue(id, 'family')); };
		lan.validate = (id, v) => namePattern.test(v || '') && v !== wan6 || '请选择设备所在的内网接口';
		web.validate = (id, v) => !v || namePattern.test(v) || '请填写路由器逻辑接口名';
	}
    if (stun) {
        const keep = optional(s, 'keepalive', '独立 TCP 保活目标', '主机:端口，空格分隔。留空继承全局设置，off 关闭。');
        keep.depends('proto','tcp');
        keep.validate = function(id,v) {return !v || v === 'off' || validServers(v, this.section.formvalue(id,'family'));};
		const lookup = value(s, 'lookup', '指定 STUN 出口', '', '留空使用「网关设置 → 基本设置」的接口。多 WAN 时可选接口或绑定地址，也可填 接口名 | ~正则。');
		lookup.rmempty = true;
		for (const item of interfaces) {
			if (!namePattern.test(item.interface || '')) continue;
			lookup.value(item.interface, item.interface + ' · 自动取址');
			const ips = [...(item['ipv4-address'] || []), ...(item['ipv6-address'] || []), ...(item['ipv6-prefix-assignment'] || []).map(p => p['local-address'])];
			for (const addr of new Set(ips.map(ip => ip?.address).filter(Boolean))) {
				const raw = item.interface + ' | ' + addr;
				if (validStunLookup(raw, addr.includes(':') ? 'ipv6' : 'ipv4') === true) lookup.value(raw, raw);
			}
		}
		lookup.validate = function(id, v) { return validStunLookup(v, this.section.formvalue(id, 'family')); };
		const test = s.option(form.DummyValue, '_test', '服务器检测');
		test.modalonly = false;
		test.textvalue = id => manualActions(map, id, 'test', [['stun', '测试服务器']]);
		const server = field(s, form.TextValue, 'server', 'STUN 服务器', '用它获取公网映射。每行填一个主机:端口，失败时按顺序切换。已在「网关设置 → STUN 与保活」设好同地址族的服务器时，可留空。');
		server.rmempty = true;
		server.rows = 3;
		server.placeholder = 'stun.example.com:3478';
		server.validate = function(id, v) {
			return validPool(v, this.section.formvalue(id, 'family'), this.section.formvalue(id, 'proto'));
		};
		serverList(server);
		number(s, 'interval', '多久保活一次（秒）', 15, 5, 25, '默认 15 秒。映射容易过期时再调短。');
		optionalNumber(s, 'timeout', '连接和应答超时（秒）', '每个阶段默认 4 秒。');
		optionalNumber(s, 'attempts', '每轮最多新建连接数', '默认 2 次，按列表顺序切换。');
		optionalNumber(s, 'retry_interval', '失败轮次间隔（秒）', '默认 5 秒。');
		const pmp = value(s, 'natpmp_gateway', 'NAT-PMP 上游网关', '', '可选。填写上游网关 IPv4，向其申请短期端口映射。与 UPnP 二选一。');
		pmp.rmempty = true;
		pmp.depends('family', 'ipv4');
		pmp.validate = function(id, v) { return validLease({ ...this.section.formvalue(id), natpmp_gateway: v }); };
		const igd = value(s, 'upnp_url', 'UPnP 控制地址', '', '填 auto:上游网关IPv4 自动发现，或填含 IPv4、端口和路径的 HTTP 控制地址。租约 180 秒，对外发布 STUN 结果。');
		igd.rmempty = true;
		igd.depends('family', 'ipv4');
		igd.validate = function(id, v) { return validLease({ ...this.section.formvalue(id), upnp_url: v }); };
		const service = field(s, form.ListValue, 'upnp_service', 'UPnP 服务类型');
		service.rmempty = true;
		service.depends('upnp_url', /^http:/);
		service.value('', 'WANIPConnection:1');
		service.value('WANIPConnection:2');
		service.value('WANPPPConnection:1');
        const qbSecret = credentialInput(s, 'qb_secret', 'qBittorrent 登录凭据', '直接粘贴单行 用户名:密码，按需登录，保存后以圆点遮挡。');
		qbSecret.depends({endpoint:/.+/});
		const endpoint = value(s, 'endpoint', 'qBittorrent 联动地址', 'http://192.168.50.10:8080/api/v2/app/setPreferences',
			'可选。目标端口填 mapped 后，在映射建立或端口变化时向此地址提交 listen_port。需由 Web API 接受来自路由器的请求。');
		endpoint.rmempty = true;
		endpoint.depends({ dest: 'mapped', mapping: '' });
		endpoint.validate = function(id, v) { return validQBEndpoint(v, this.section.formvalue(id, 'dest')); };
	}
	modalTabs(s, 'family proto port _target_ipv4 _target_ipv6 _local_port dest mapping' + (stun ? ' rewrite_source server' : ' lookup _lan_lookup _web_lookup'),
		['limits', '限速与来源限制', 'filter max_connections rate_kib rate_in_kib rate_out_kib ip_connections ip_rate_kib ip_rate_in_kib ip_rate_out_kib port_connections port_rate_kib port_rate_in_kib port_rate_out_kib flow_rate_kib flow_rate_in_kib flow_rate_out_kib access_log active_hours'],
		...(stun ? [['mapping_options', '保活与联动', 'lookup interval keepalive timeout attempts retry_interval natpmp_gateway upnp_url upnp_service endpoint qb_secret']] : []));
	const render = s.render.bind(s);
	s.render = async function() {
		const node = await render();
		if (!map.readonly) node.appendChild(trafficButton());
		return node;
	};
}

function validOrigins(raw) {
	if (!raw) return true;
	const items = raw.trim().split(/\s+/);
	if (items.length > 16) return '最多填写 16 个跨域来源';
	for (const item of items) {
		if (!/^https?:\/\/[^/?#*@%]+$/.test(item) || validURL(item, false) !== true || new URL(item).port === '0') return '请填写仅含协议、主机和可选端口的 HTTP(S) 来源';
	}
	return true;
}

function proxyOptions(s, key, mode) {
    const network = select(s,'outbound','出站地址族',{'':'自动',tcp4:'IPv4',tcp6:'IPv6'},'通过代理时限制到代理服务器的连接。');
    network.rmempty = true;
    if (s.sectiontype !== 'ddns') network.depends(key,mode);
	const proxy = value(s, 'proxy', '出站代理', '', '可选，例如 http://127.0.0.1:8080 或 socks5://127.0.0.1:1080。');
	proxy.rmempty = true;
	if (s.sectiontype !== 'ddns') proxy.depends(key, mode);
	proxy.validate = (id, v) => validRequestProxy(v);
	const login = credentialInput(s, 'proxy_secret', '代理凭据', '直接粘贴单行 用户名:密码，保存后以圆点遮挡。');
	login.depends(s.sectiontype === 'ddns' ? {proxy: /.+/} : { [key]: mode, proxy: /.+/ });
}

function requestOptions(s, key, mode) {
	const dns = mode === 'callback';
	const start = s.children.length;
	optionalNumber(s, 'timeout', '请求超时（秒）', '默认 5 秒。').depends(key, mode);
	optionalNumber(s, 'retries', '失败后重试次数', dns ? '留空持续重试。0 或达到上限后等下次例行检查。' : '留空时事件持续重试，定时任务等下次调度。0 表示不重试。').depends(key, mode);
	optionalNumber(s, 'retry_interval', '重试间隔（秒）', dns ? '默认 60 秒。' : '默认 10 秒。').depends(key, mode);
	proxyOptions(s, key, mode);
	select(s, 'method', '请求方法', { POST: 'POST', GET: 'GET', PUT: 'PUT', PATCH: 'PATCH', DELETE: 'DELETE', HEAD: 'HEAD' }).depends(key, mode);
	const example = mode === 'callback' ? '{"host":"{host}","ip":"{value}"}' : '{"ip":"{ip}","port":{port}}';
	for (const [name, label, hint] of [['headers', '请求头', '每行一个，例如 Authorization: Bearer {secret}'], ['payload', '请求体', '例如 ' + example + '，请在请求头中指定 Content-Type。']]) {
		const text = field(s, form.TextValue, name, label, hint);
		text.rows = 3;
		text.rmempty = true;
		text.depends(key, mode);
	}
    optional(s,'optional_fields','允许缺少的变量','用空格分隔，如 {ip} {host}。缺失时填空字符串。').depends(key, mode);
	const success = value(s, 'success', '成功字符串', '', '留空按 HTTP 2xx 判断。填写后还须在响应正文前 16 KiB 中找到指定文字，区分大小写。');
	success.rmempty = true;
	success.depends(key, mode);
	success.validate = (id, v) => !v || new TextEncoder().encode(v).length <= 256 || '最多 256 字节';
	if (!dns) {
		// An entire shared request replaces these fields. A shared body only
		// replaces the payload.
		for (const option of s.children.slice(start)) {
			for (const dep of option.deps) dep.hook_template = option.option === 'payload' ? /^(?!(shared|global)$).*/ : /^(?!shared$).*/;
		}
	}
}

function validRequestProxy(raw, secret) {
	if (secret && (!raw || !namePattern.test(secret))) return '代理认证需要代理地址和有效凭据';
	if (!raw) return true;
	const match = /^(?:https?|socks5):\/\/(?:\[[\da-f:]+\]|[\w.-]+):(\d+)$/.exec(raw);
	return match && +match[1] > 0 && +match[1] <= 65535 || '请填写 HTTP、HTTPS 或 SOCKS5 代理地址及端口';
}

const sharedFields = {endpoint:'地址', method:'方法', headers:'请求头', payload:'请求体', secret:'凭据', proxy:'代理地址', proxy_secret:'代理凭据', outbound:'出站地址族', timeout:'超时（秒）', retries:'重试次数', retry_interval:'重试间隔（秒）', success:'成功字符串', optional_fields:'允许缺少的变量'};
function validWebhook(r, editing = false) {
    if (r.hook_template === 'shared') {
        r = { ...r, hook_template: '' };
        for (const key of Object.keys(sharedFields)) r[key] = uci.get('qingdu','main','hook_' + key);
		editing = false;
    }
	const proxy = validRequestProxy(r.proxy, editing ? null : r.proxy_secret);
	if (proxy !== true) return proxy;
	if ((r.optional_fields || '').trim().split(/\s+/).some(field => field && (field === '{secret}' || !/^\{[a-zA-Z0-9_]+\}$/.test(field))))
		return '允许缺少的变量请用花括号包围，凭据必须提供';
	if (r.method && !['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'].includes(r.method)) return '请求方法无效';
	if (r.hook_template === 'global') {
		r = { ...r, payload: uci.get('qingdu', 'main', 'hook_payload') };
		if (!r.payload) return '请先在「网关设置 → Webhook 模板」填写共享请求体';
	} else if (r.hook_template) {
		if (!['wecom', 'dingtalk', 'feishu'].includes(r.hook_template) || (r.method || 'POST') !== 'POST' || !r.payload) return '消息模板需要 POST 和消息正文';
		if (/^content-type:/im.test(r.headers || '') && !/^content-type:\s*application\/json(?:\s*;|\s*$)/im.test(r.headers)) return '消息模板需要 application/json';
		r = { ...r, payload: JSON.stringify(r.payload) };
	}
	if (validURL(r.endpoint, false) !== true || !/^https?:\/\//i.test(r.endpoint) || /[{}]/.test(r.endpoint.split(/[/?]/)[2]) || r.endpoint.includes('#'))
		return '请填写主机固定的 HTTP 或 HTTPS 地址';
	const url = new URL(r.endpoint);
	const host = url.hostname.replace(/^\[|\]$/g, '');
	if (url.port === '0') return 'Webhook 端口无效';
	const bytes = new TextEncoder();
	if (bytes.encode(r.success || '').length > 256 || /[\r\n]/.test(r.success || '')) return '成功字符串限单行 256 字节';
	if (bytes.encode(r.endpoint).length > 4096 || bytes.encode(r.headers || '').length > 8192 || bytes.encode(r.payload || '').length > 32768)
		return 'Webhook 模板过长';
	const local = validation.parseIPv4(host) && /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(host);
	if (url.protocol === 'http:' && !local && host !== '::1' && !/^f[cd][\da-f]{2}:/.test(host))
		return 'HTTP 仅可使用内网或回环 IP，其他地址请使用 HTTPS';
	for (const line of (r.headers || '').split('\n')) {
		if (!line.trim()) continue;
		const key = line.split(':', 1)[0];
		if (!line.includes(':') || !/^[!#$%&'*+.^_\x60|~a-zA-Z0-9-]+$/.test(key)) return '请求头应每行填写一个 名称: 值';
		if (/^(host|content-length|transfer-encoding|connection|trailer|upgrade)$/i.test(key)) return '请移除主机或传输控制头';
	}
	if (r.schedule === '@stun' && !r.mapping) return '映射变化触发需要选择 STUN 规则';
	const cert = r.schedule === '@cert';
	if (cert && !r.mapping) return '请选择已启用的证书';
	const dns = r.schedule === '@ddns';
	if (dns && !r.mapping) return '请选择已启用的动态域名规则';
	if (r.payload && /^content-type:\s*application\/(?:[\w.-]+\+)?json(?:\s*;|\s*$)/im.test(r.headers || '')) {
		try { JSON.parse(r.payload.replace(/\{port\}/g, '12345')); }
		catch (err) { return 'Webhook 请求体须为有效 JSON，字符串变量请加双引号'; }
	}
	for (const key of [r.endpoint, r.headers, r.payload].join(' ').match(/[{][a-zA-Z0-9_]+[}]/g) || []) {
		if (key !== '{secret}' && (r.optional_fields || '').split(/\s+/).includes(key)) continue;
		if (key === '{secret}') {
			const keyName = r.provider === 'callback' ? r.api_secret : r.secret;
			if (editing ? !validCredential(keyName) : !namePattern.test(keyName || '')) return '使用 {secret} 时请填写对应的凭据';
		} else if (r.provider === 'callback') {
			if (!['{rule}', '{host}', '{type}', '{value}'].includes(key)) return '自定义 DNS 请求含未知变量';
		} else if (cert) {
			if (!['{rule}', '{fingerprint}', '{expires}'].includes(key)) return '证书回调模板含未知变量';
		} else if (dns) {
			if (!['{rule}', '{host}', '{type}', '{value}', '{status}', '{error}'].includes(key)) return '动态域名回调模板含未知变量';
		} else if (!['{ip}', '{port}', '{addr}', '{rule}', '{proto}'].includes(key)) return '模板含未知变量';
		else if (!r.mapping) return '使用映射变量时请选择 STUN 规则';
	}
	return true;
}

function validProbeURL(v) {
	return v.length <= 2048 && v.startsWith('https://') && !/[{}?#]/.test(v) && validURL(v, true) === true || '请填写固定的 HTTPS 探测节点地址';
}

function jobSource(entry, row) {
	if (row.action === 'check') return ['stun', 'forward', 'web_access'].includes(entry['.type']);
	if (row.action === 'webhook' && row.schedule === '@cert') return entry['.type'] === 'cert';
	if (row.action === 'webhook' && row.schedule === '@ddns') return entry['.type'] === 'ddns';
	return entry['.type'] === 'stun';
}

const schedules = { '@manual': '仅手动执行', '@boot': '轻渡启动时', '@every 5m': '每 5 分钟', '0 3 * * *': '每天凌晨 3 点', '@stun': 'STUN 映射变化时', '@ddns': '动态域名同步结果变化时', '@cert': '证书变化时' };

function validSchedule(action, value) {
	if (!value) return '请选择触发时间';
	if (action === 'mail') return value === '@stun' || '映射邮件须在 STUN 映射变化时发送';
	if (value === '@stun') return ['script', 'webhook'].includes(action) || '请选择脚本、Webhook 或映射邮件';
	if (value === '@ddns' || value === '@cert') return action === 'webhook' || '动态域名和证书事件只支持 Webhook';
	if (value.startsWith('@once ')) {
		const time = value.slice(6);
		const date = time.slice(0, 10);
		return /^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(time) &&
			Number.isFinite(Date.parse(time)) && new Date(date).toISOString().slice(0, 10) === date || '请填写带时区的完整日期时间，例如 @once 2027-01-01T08:00:00+08:00';
	}
	if (['@manual', '@boot'].includes(value)) return true;
	const cron = value.trim().replace(/^(?:CRON_)?TZ=\S+\s+/, '');
	if (/^@(yearly|annually|monthly|weekly|daily|midnight|hourly)$/.test(cron)) return true;
	if (cron.startsWith('@every ')) return /^@every [+-]?(?:0|(?:(?:\d+\.?\d*|\.\d+)(?:ns|us|µs|μs|ms|s|m|h))+)$/.test(cron) || '请在 @every 后填写间隔，例如 @every 5m';
	const fields = cron.toLowerCase().split(/\s+/);
	if (fields.length !== 5) return '请使用五段 Cron 表达式，依次为分、时、日、月、星期';
	const ranges = [['分钟', 0, 59], ['小时', 0, 23], ['日期', 1, 31], ['月份', 1, 12, 'jan feb mar apr may jun jul aug sep oct nov dec'], ['星期', 0, 6, 'sun mon tue wed thu fri sat']];
	for (const [i, field] of fields.entries()) {
		const [label, min, max, names] = ranges[i];
		const number = token => /^\d+$/.test(token) ? Number(token) : names ? names.split(' ').indexOf(token) + min : NaN;
		for (const item of field.split(',')) {
			const [range, step, extra] = item.split('/');
			if (extra != null || step != null && (!/^\d+$/.test(step) || +step < 1)) return label + '的步长须为正整数';
			if (range === '*' || range === '?') continue;
			const bounds = range.split('-').map(number);
			if (bounds.length > 2 || bounds.some(n => !Number.isInteger(n) || n < min || n > max) || bounds[1] < bounds[0])
				return label + '范围为 ' + min + '～' + max;
		}
	}
	return true;
}

function jobs(map) {
	const actions = { group: '任务组', backup: '本地配置快照', sync: '同步内核规则', ddns: '更新动态域名', cert: '检查证书续期', script: '运行脚本', webhook: 'Webhook', mail: 'STUN 映射邮件', check: '公网可达性检测' };
	const s = grid(map, 'job', '计划任务', '设置任务要做什么、何时执行。例如 STUN 映射变动后发邮件，或定时检查公网能否连到服务。',
		r => (schedules[r.schedule] || (r.schedule || '').replace(/^@once /, '执行一次 · ')) + ' · ' + actions[r.action] + (r.mapping ? ' · ' + r.mapping : ''));
	const render = s.render.bind(s);
	s.render = function() {
		return Promise.resolve(render()).then(node => {
			if (map.readonly) return node;
			const btn = E('button', { 'class': 'btn cbi-button cbi-button-action qd-probe', 'type': 'button', 'disabled': 'disabled' }, '检测已启用的公网任务');
			btn.addEventListener('click', ui.createHandlerFn(this, async () => {
				try {
					const result = await fs.exec('/etc/init.d/qingdu', ['probe']);
					if (result.code !== 0) throw new Error('轻渡服务未运行');
					ui.addNotification(null, E('p', {}, '检测已触发，结果将更新在运行状态中。'), 'info');
				} catch (err) {
					ui.addNotification(null, E('p', {}, '触发公网检测失败 · ' + err.message));
				}
			}));
			node.appendChild(btn);
			return node;
		});
	};
	const test = s.option(form.DummyValue, '_test', '手动执行');
	test.modalonly = false;
	test.textvalue = id => uci.get('qingdu', id, 'action') === 'webhook' ? manualActions(map, id, 'test', [['webhook', '发送测试']]) : manualActions(map,id,'test',[['job','执行']]);
	select(s, 'action', '要做什么', actions).default = 'sync';
	const delay = optional(s, 'delay', '执行前延时（秒）', '默认立即执行。映射、证书或 DDNS 结果在等待期间变化时，从最新变化重新计时。发送测试立即执行。');
    delay.datatype = 'range(0,86400)';
    value(s,'tasks','子任务名','','用空格分隔，最多 16 个仅手动任务，支持串行或并行。').depends('action','group');
    field(s,form.Flag,'parallel','并行执行').depends('action','group');
    field(s,form.Flag,'stop_error','出错时停止后续任务').depends('action','group');
	const cron = select(s, 'schedule', '什么时候执行', { ...schedules, custom: '自定义时间或间隔' });
	cron.depends('action', /^(?!mail$).+/);
	cron.load = function(id) {
		const when = uci.get('qingdu', id, 'schedule');
		return when && !Object.hasOwn(schedules, when) ? 'custom' : when;
	};
	cron.checkDepends = function(id) {
		const active = form.ListValue.prototype.checkDepends.call(this, id);
		const select = this.map.findElement('data-field', this.cbid(id))?.querySelector('select');
		if (!active || !select) return active;
		const action = this.section.formvalue(id, 'action');
		for (const item of select.options) {
			if (!['@cert', '@ddns', '@stun'].includes(item.value)) continue;
			item.hidden = item.disabled = validSchedule(action, item.value) !== true;
			if (item.selected && item.hidden && this.lastAction && this.lastAction !== action) select.value = '@manual';
		}
		this.lastAction = action;
		return active;
	};
	cron.write = function(id, v) {
		if (v !== 'custom') uci.set('qingdu', id, 'schedule', v);
	};
	cron.remove = function(id) {
		if (this.section.formvalue(id, 'action') === 'mail') uci.set('qingdu', id, 'schedule', '@stun');
	};
	cron.validate = function(id, v) {
		return v === 'custom' || validSchedule(this.section.formvalue(id, 'action'), v);
	};
	const spec = value(s, '_schedule', '自定义时间或间隔', '0 3 * * *', '每天凌晨 3 点填 0 3 * * *。每隔 10 分钟填 @every 10m。只执行一次可填 @once 2027-01-01T08:00:00+08:00。');
	spec.ucioption = 'schedule';
	spec.depends('schedule', 'custom');
	spec.load = function(id) {
		const when = uci.get('qingdu', id, 'schedule');
		return Object.hasOwn(schedules, when) ? '' : when;
	};
	spec.remove = () => {};
	spec.validate = function(id, v) {
		if (['@cert', '@ddns', '@stun'].includes(v)) return '请在「什么时候执行」中直接选择变更事件';
		return validSchedule(this.section.formvalue(id, 'action'), v);
	};
	const mapping = reference(s, 'mapping', '跟踪或检测哪条规则', ['stun', 'forward', 'web_access', 'ddns', 'cert'], '不指定规则', null, jobSource);
	mapping.description = '邮件在选中的 STUN 首次取得映射或地址、端口变化时发送。公网检测选要检查的入口。普通定时 Webhook 可留空。';
	mapping.depends('action', 'webhook');
	mapping.depends('action', 'mail');
	mapping.depends('action', 'check');
	mapping.depends({ action: 'script', schedule: '@stun' });
	const validateSource = mapping.validate;
	mapping.validate = function(id, v) {
		const action = this.section.formvalue(id, 'action');
		const schedule = this.section.formvalue(id, 'schedule');
		if (!v) return action === 'webhook' && !['@stun', '@ddns', '@cert'].includes(schedule) || '请选择要跟踪或检测的规则';
		return validateSource.call(this, id, v);
	};
	const endpoint = value(s, 'endpoint', '请求地址', 'https://example.com/hooks', '通用变量 {rule}、{secret}。STUN 可用 {proto}、{ip}、{port}、{addr}。@ddns 可用 {host}、{type}、{value}、{status}、{error}。@cert 可用 {fingerprint}、{expires}。');
	endpoint.depends({action:'webhook', hook_template:/^(?!shared$).*/});
	endpoint.depends('action', 'check');
	endpoint.validate = function(id, v) {
		const row = this.section.formvalue(id);
		return row.action === 'check' ? validProbeURL(v) : validWebhook({ ...row, endpoint: v }, true);
	};
	const smtp = value(s, 'server', 'SMTPS 服务器', 'smtp.example.com:465', '使用隐式 TLS 和 AUTH PLAIN。');
	smtp.depends('action', 'mail');
	smtp.validate = (id, v) => validServer(v, null);
	const sender = value(s, 'email', '发件邮箱', 'sender@example.com', '同时用作 SMTP 登录账号。');
	sender.depends('action', 'mail');
	sender.validate = (id, v) => validMailbox(v);
	const recipient = value(s, 'recipient', '收件邮箱', 'recipient@example.com');
	recipient.depends('action', 'mail');
	recipient.validate = (id, v) => validMailbox(v);
	const template = field(s, form.ListValue, 'hook_template', '通知格式', '自定义由本任务填写请求。共享模板来自「网关设置 → Webhook 模板」。企业微信、钉钉和飞书模板会用 POST 发送文本消息。');
	template.rmempty = true;
	template.depends('action', 'webhook');
	for (const [key, title] of Object.entries({ '': '自定义', global: '只复用共享请求体', shared: '复用整份共享请求', wecom: '企业微信文本', dingtalk: '钉钉文本', feishu: '飞书文本' })) template.value(key, title);
	requestOptions(s, 'action', 'webhook');
	const credential = credentialInput(s, 'secret', '通知或检测凭据', 'Webhook、邮件和公网检测按需直接粘贴令牌或密码，保存后以圆点遮挡。');
	credential.depends({ action: 'webhook', hook_template: /^(?!shared$).*/ });
	credential.depends('action', 'mail');
	credential.depends('action', 'check');
	credential.validate = function(id, v) {
		const action = this.section.formvalue(id, 'action');
		if (!v) return action === 'webhook' || '请填写邮件或公网检测凭据';
		if (action === 'check' && v !== savedCredential && !/^[a-zA-Z0-9_-]{32,128}$/.test(v.trim())) return '检测令牌须为 32 至 128 位英文字母、数字、下划线或短横线';
		return validCredential(v) || '请填写单行凭据';
	};
	namedValue(s, 'script', '脚本文件名', 'refresh', '脚本存放于 /etc/qingdu/jobs/，由 root 持有，权限设为 700。').depends('action', 'script');
	modalTabs(s, 'action schedule _schedule mapping hook_template endpoint method payload server email recipient secret script tasks',
		['request', '请求细调', 'headers outbound proxy proxy_secret timeout retries retry_interval success optional_fields']);
}

function validateOrder(row) {
	if (row.ca_url && (row.staging === '1' || validURL(row.ca_url, true) !== true)) return '自定义 CA 请填写 HTTPS 目录地址并关闭测试环境';
	if (row.agree !== '1' || !/^[^\s@]+@[^\s@]+$/.test(row.email || '')) return '请填写联系邮箱并同意所选 CA 服务条款';
	if (row.challenge === 'http') return validHTTPHosts(row.host);
	if (!row.secret) return 'DNS 验证需要 DNS 服务商凭据';
	if (['alidns', 'dnspod'].includes(row.provider) && !row.domain) return '阿里云或腾讯云 DNS 验证需要填写主域名';
	return validACMEHosts(row.host || '', row.domain) || '请核对签发域名和所属主域名';
}

function certificates(map) {
	const s = grid(map, 'cert', 'HTTPS 证书', '导入已有证书或自动申请。添加后，在对应 Web 服务中选用这张证书。',
		r => r.mode === 'pem' ? '本地 PEM' : r.host + (r.staging === '1' ? ' · 测试环境' : ' · ACME'));
	const manual = s.option(form.DummyValue, '_manual', '已生效规则操作');
	manual.modalonly = false;
	manual.textvalue = id => manualActions(map, id, 'cert', [['renew', uci.get('qingdu', id, 'mode') === 'pem' ? '重新加载' : '立即续签']]);
	select(s, 'mode', '证书从哪里来', { pem: '导入本地证书和私钥（PEM）', acme: '自动申请和续期（ACME）' });
	for (const [k, label] of [['chain', '证书链路径'], ['key', '私钥路径']]) {
		const o = value(s, k, label, '/etc/ssl/' + k + '.pem');
		o.depends('mode', 'pem');
		o.validate = (id, v) => /^\/etc\/.+[^/]$/.test(v) && !/\/(?:\.{1,2})?(?:\/|$)/.test(v) || '请使用 /etc/ 下的完整文件路径';
	}
    select(s,'challenge','如何证明域名归你',{dns:'添加 DNS 记录（DNS-01）',http:'通过网站端口验证（HTTP-01）'},'申请泛域名用 DNS 验证。HTTP 验证要求从公网的 80 端口访问轻渡站点。').depends('mode','acme');
	const host = domain(s, true);
	host.description = 'DNS 验证可合签 example.com *.example.com。HTTP 验证填单个或多个普通域名、公网 IP。多个名称用空格分隔。';
	host.depends('mode', 'acme');
	const days = value(s, 'renew_days', '提前续期天数', '30', '到期前 1 至 60 天开始自动续期，默认 30 天。');
	days.rmempty = true;
	days.depends('mode', 'acme');
	days.validate = (id, v) => validRenewDays(v);
	const email = value(s, 'email', '联系邮箱', 'admin@example.com');
	email.depends('mode', 'acme');
	email.validate = (id, v) => /^[^\s@]+@[^\s@]+$/.test(v) || '请填写有效邮箱';
	select(s,'provider','DNS 服务商',{cloudflare:'Cloudflare',alidns:'阿里云 DNS',dnspod:'腾讯云 DNSPod'}).depends({mode:'acme',challenge:'dns'});
    zone(s).depends({mode:'acme',challenge:'dns',provider:'cloudflare'});
	const zoneName = optional(s, 'domain', '主域名', '阿里云、腾讯云必填。填入后可合签同一区域内最多 20 个名称。');
	zoneName.depends({ mode: 'acme', challenge: 'dns' });
	zoneName.validate = function(id, v) {
		return !v && this.section.formvalue(id, 'provider') === 'cloudflare' || validHost(v || '') || '请填写 DNS 服务商托管的主域名';
	};
    select(s,'key_type','证书私钥',{p256:'P-256',p384:'P-384',rsa2048:'RSA 2048',rsa3072:'RSA 3072'}).depends('mode','acme');
	const ca = optional(s, 'ca_url', 'CA 目录 URL', '留空使用 Let’s Encrypt。填写自定义目录时关闭测试环境。');
	ca.depends('mode', 'acme');
	ca.validate = function(id, v) {
		return !v || this.section.formvalue(id, 'staging') !== '1' && validURL(v, true) === true || '请用 HTTPS 目录地址并关闭测试环境';
	};
	optional(s, 'profile', '签发配置名称', '由 CA 提供。').depends('mode', 'acme');
	const resolver = optional(s, 'resolver', '递归 DNS', '填写 IP:端口 或 [IPv6]:端口。');
	resolver.depends({ mode: 'acme', challenge: 'dns' });
	resolver.validate = (id, v) => !v || validServer(v, null) === true && /^(?:\[.+\]|\d+\.\d+\.\d+\.\d+):/.test(v) || '请填写 IP 和端口';
	const wait = optional(s, 'dns_wait', 'TXT 检查间隔（秒）', '1～120 秒。');
	wait.depends({ mode: 'acme', challenge: 'dns' });
	wait.datatype = 'range(1,120)';
	const timeout = optional(s, 'order_timeout', '订单超时（秒）', '30～1800 秒。');
	timeout.depends('mode', 'acme');
	timeout.datatype = 'range(30,1800)';
    const eabSecret = credentialInput(s, 'eab_secret', 'EAB 凭据', '直接粘贴 KID:Base64URL 密钥，保存后以圆点遮挡。');
    eabSecret.depends('mode', 'acme');
    proxyOptions(s,'mode','acme');
    optional(s,'export','证书导出名','合并证书与私钥，保存到 /etc/qingdu/export/名称.pem');
    optional(s,'deploy_script','证书部署脚本','启动或变更后执行 /etc/qingdu/jobs/ 下的脚本。');
	const credential = secret(s);
	credential.validate = (id, v) => validCredential(v) || '请填写 DNS 服务商凭据';
	credential.depends({mode:'acme',challenge:'dns'});
	field(s, form.Flag, 'staging', '使用测试环境', '测试证书仅用于验证签发流程。').depends('mode', 'acme');
	const agree = field(s, form.Flag, 'agree', '同意所选 CA 服务条款');
	agree.depends('mode', 'acme');
	agree.validate = (id, v) => v === '1' || '申请证书需要同意服务条款';
	modalTabs(s, 'mode chain key host challenge provider domain secret email agree');
}

function waf(map, liteOnly) {
	const s = grid(map, 'waf', '访问防护', '在 Web 服务中选择策略。端口转发或 STUN 可引用策略里的 IP 名单。多个站点共用同一策略时，共用每个来源 IP 的计数。',
		r => (r.engine === 'crs' ? 'Coraza / OWASP CRS' : r.engine === 'filter' ? 'IP 与限频' : '轻量引擎') + (r.mode === 'observe' ? ' · 观察' : ' · 拦截'));
	const engine = select(s, 'engine', '检查什么', { lite: '轻量 Web 请求检查', filter: '只用 IP 名单与限频', crs: 'Coraza + OWASP CRS（需 Coraza 版）' });
	engine.validate = (id, v) => v !== 'crs' || !liteOnly || '请先安装 Coraza 版，再启用 CRS';
	select(s, 'mode', '命中后怎么处理', { block: '拦截请求', observe: '只观察并计数' });
	for (const [key, label] of [['allow', '允许来源'], ['deny', '拒绝来源']]) {
		const o = value(s, key, label, '192.168.50.0/24', '填写 IP 或 CIDR，多个用空格分隔。拒绝规则优先。');
		o.rmempty = true;
		o.datatype = 'list(or(ipaddr("nomask"),cidr))';
	}
	for (const [key, label] of [['path', '拦截路径'], ['agent', '拦截 User-Agent']]) {
		const o = value(s, key, label, '', '可选，使用忽略大小写的 Go 正则表达式。');
		o.rmempty = true;
		o.datatype = 'maxlength(512)';
	}
	number(s, 'ipv6_prefix', 'IPv6 限频与封禁前缀长度', 128, 32, 128, '名单仍按原地址判断。');
	number(s, 'rate', '每 IP 每秒请求上限', 30, 0, 100000, '填 0 关闭限流。');
	number(s, 'hits', '60 秒内封禁阈值', 6, 0, 10000, '填 0 关闭自动封禁。');
	number(s, 'ban', '封禁时长（秒）', 300, 1, 86400);
	number(s, 'body', '请求体上限（KiB）', 128, 0, 512, '拦截模式下超限返回 413。填 0 跳过请求体检查。');
	modalTabs(s, 'engine mode allow deny rate', ['checks', '拦截与封禁', 'path agent ipv6_prefix hits ban body']);
}

function gatewaySettings(map) {
	const s = map.section(form.NamedSection, 'main', 'global', '网关设置');
	s.hidetitle = true;
	s.tab('basic', '基本设置');
	s.tab('stun', 'STUN 与保活');
	s.tab('webhook', 'Webhook 模板');
	s.tab('advanced', '高级设置');
	s.selected_tab = 'basic';
	field(s, form.Flag, 'enabled', '启用轻渡网关', '总开关。关闭后轻渡管理的服务和规则会停用。');
	namedValue(s, 'wan', '外网 IPv4 接口', 'wan', '通常填 wan，用于读取路由器的外网 IPv4 地址。').default = 'wan';
	namedValue(s, 'wan6', '外网 IPv6 接口', 'wan6', '通常填 wan6，用于读取路由器的外网 IPv6 地址。').default = 'wan6';
	for (const option of s.children) option.tab = 'basic';
	const pools = [
		['servers_', '默认 STUN 服务器', '当规则没有单独填写服务器时，UDP 使用此列表。TCP 没有专用列表时也使用此列表。'],
		['tcp_servers_', 'TCP 专用 STUN 服务器', '只给未单独指定服务器的 TCP 规则使用。留空时 TCP 使用默认列表。'],
		['tcp_keepalive_', '额外的 TCP 保活目标', '供 TCP 规则维持连接。只有需要连接额外地址来保活时才填。']
	];
	for (const [family, label] of Object.entries(families)) {
		for (const [key, title, hint] of pools) {
			const pool = field(s, form.TextValue, key + family, label + ' ' + title, hint + ' 每行一项，格式为主机:端口。');
			pool.tab = 'stun';
			pool.rows = 3;
			pool.rmempty = true;
			pool.validate = (id, v) => !v || !v.trim() || validServers(v, family);
			serverList(pool);
		}
	}
	const total = optional(s, 'global_connections', '转发总连接上限', '各地址族、各协议分别计算，只统计经同族地址改写转给内网的连接。留空不限。需要 nft_connlimit。');
	total.tab = 'advanced';
	total.datatype = 'range(1,1000000)';
	field(s, form.Flag, 'persist_history', '重启后保留最近记录', '保存每条 DDNS 和 Webhook 最近六项记录。正常运行时最多每 15 分钟写一次，停服时也保存。').tab = 'advanced';
	const hints = {
		endpoint: '选择复用整份请求的任务将调用此地址。填固定主机的 HTTP(S) 网址。',
		method: '通常是 POST。按接收端要求填写。',
		headers: '每行一个请求头，例如 Content-Type: application/json。',
		payload: '使用「共享请求体」或「整份共享请求」的任务都会复用这里的内容。',
		secret: '直接粘贴单行凭据，用于替换 {secret}。',
		proxy: '通知需要经过代理时填代理地址及端口。',
		proxy_secret: '代理要求认证时直接粘贴一行 用户名:密码。',
		outbound: '选择 IPv4 或 IPv6。留空由系统选择。',
		timeout: '留空使用 5 秒。', retries: '填 0 表示失败后不重试。', retry_interval: '留空使用 10 秒。',
		success: '留空时 HTTP 2xx 即为成功。填写后响应中也须出现这段文字。',
		optional_fields: '多个变量用空格分隔，例如 {ip} {host}。缺少这些变量时替换成空字符串。'
	};
	for (const [key, label] of Object.entries(sharedFields)) {
		const text = ['headers', 'payload'].includes(key);
		const o = ['secret', 'proxy_secret'].includes(key)
			? credentialInput(s, 'hook_' + key, '共享' + label, hints[key])
			: optional(s, 'hook_' + key, '共享' + label, hints[key], text ? form.TextValue : form.Value);
		o.tab = 'webhook';
		if (text) o.rows = 3;
		if (key === 'method') for (const method of ['POST', 'GET', 'PUT', 'PATCH', 'HEAD', 'DELETE']) o.value(method);
		if (key === 'outbound') { o.value('tcp4', 'IPv4'); o.value('tcp6', 'IPv6'); }
	}
}

return view.extend({
	load() {
		const interfaces = rpc.declare({ object: 'network.interface', method: 'dump', expect: { interface: [] } });
		const leases = rpc.declare({ object: 'dhcp', method: 'ipv6leases', expect: { device: {} } });
		const hosts = rpc.declare({ object: 'luci-rpc', method: 'getHostHints', expect: { '': {} } });
		return Promise.all([uci.load('qingdu'), loadStatus(), L.resolveDefault(fs.read('/usr/share/qingdu/edition'), ''),
			L.resolveDefault(interfaces(), []), L.resolveDefault(leases(), {}), L.resolveDefault(hosts(), {})]);
	},
	render(data) {
		const map = new form.Map('qingdu');
		const activeEntries = activeWebEntries(uci.sections('qingdu'));
		const liteOnly = data[2].trim() === 'lite' || (!data[2] && data[1]?.edition === '轻量版');
		map.tabbed = true;
		map.parse = async function() {
			await form.Map.prototype.parse.call(this);
			const closing = closingWebEntries(activeEntries);
			checkBindings(liteOnly, closing);
			for (const name of closing) uci.set('qingdu', name, 'enabled', '0');
			if (closing.size) ui.addNotification(null, E('p', {}, '原端口已无启用的站点，同时关闭外网入口 ' + [...closing].join('、')), 'info');
			await warnRedirects();
		};
		overview(map);
		const devices = deviceGroups(data[5], data[3]);
		ddns(map, data[3], data[4], devices);
		sites(map, data[3]);
		route(map, false, data[3], devices);
		route(map, true, data[3], devices);
		jobs(map);
		certificates(map);
		waf(map, liteOnly);
		gatewaySettings(map);
		// Group both LuCI sections before the tab widget indexes its children.
		map.renderChildren = async function(...args) {
			const nodes = await form.Map.prototype.renderChildren.apply(this, args);
			const site = nodes.find(node => node.dataset?.tab === 'site');
			const index = nodes.findIndex(node => node.dataset?.tab === 'web_access');
			if (site && index >= 0) {
				const [access] = nodes.splice(index, 1);
				access.removeAttribute('data-tab');
				access.removeAttribute('data-tab-title');
				site.appendChild(access);
			}
			return nodes;
		};
		let state = data[1];
		map.renderContents = function() {
			return form.Map.prototype.renderContents.call(this).then(node => {
				for (const entry of activeWebEntries(uci.sections('qingdu'))) activeEntries.add(entry);
				updateStatus(node, state);
				return node;
			});
		};
		const css = `
		#qd-view .cbi-tabmenu { display:flex; flex-wrap:wrap; gap:.25rem }
		#qd-view .qd-overview { padding:0 .15rem .75rem }
		#qd-view div[data-tab-active='false'], .cbi-modal [id^='container.qingdu.'][data-tab-active='false'] { display:none }
		#qd-view .qd-metrics { display:grid; grid-template-columns:repeat(4,1fr); gap:1rem; margin:1rem 0 }
		#qd-view .qd-metrics>div { border-left:3px solid #8496a73d; padding-left:1rem; overflow-wrap:anywhere }
		#qd-view .qd-metrics>div:first-child { border-color:#179b89 }
		#qd-view .qd-metrics small { display:block; opacity:.76; min-height:1.4em; font-size:.9em }
		#qd-view .qd-metrics strong { font-size:1.45em; font-variant-numeric:tabular-nums; line-height:1.6 }
		#qd-view .qd-service[data-active='1'] { color:#149684 }
		#qd-view .qd-error:empty, #qd-view .qd-firewall:empty { display:none }
		#qd-view .qd-firewall { margin-bottom:1rem; font-size:.95em }
		#qd-view .qd-links { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.65rem; margin:1.2rem 0 }
		#qd-view .qd-link { display:flex; flex-direction:column; align-items:flex-start; gap:.3rem; text-align:left; white-space:normal;
			min-width:0; padding:.8rem .9rem; border:1px solid #8496a765; border-radius:.45rem; background:transparent; color:inherit; cursor:pointer }
		#qd-view .qd-link:hover, #qd-view .qd-link:focus-visible { border-color:#168675; background:#16867512 }
		#qd-view .qd-link strong { font-size:1.08rem }
		#qd-view .qd-link span { flex:1 }
		#qd-view .qd-link small, #qd-view .qd-name-help { opacity:.78 }
		#qd-view .cbi-section-create { display:flex; align-items:center; flex-wrap:wrap; gap:.45rem; max-width:100%; box-sizing:border-box }
		#qd-view .cbi-section-create>div:first-child { flex:0 1 17rem; min-width:0 }
		#qd-view .qd-name-help { display:block; flex:1 1 25rem; white-space:normal; line-height:1.55 }
		#qd-view .qd-stats, #qd-view .qd-probe { margin-top:.75rem }
		#qd-view [data-manual] { display:flex; flex-wrap:wrap; gap:.35rem }
		#qd-view [data-manual] small { flex-basis:100%; overflow-wrap:anywhere }
		#qd-view [data-manual] details { flex-basis:100%; overflow-wrap:anywhere }
		#qd-view [data-manual] summary { cursor:pointer }
		#qd-view tr[data-sid] > td:first-child { overflow-wrap:anywhere; min-width:5rem }
		#qd-view th[data-name='enabled'], #qd-view td[data-name='enabled'] { white-space:nowrap; min-width:3rem }
		#qd-view [data-name="_summary"], #qd-view [data-name="_status"] { white-space:normal; overflow-wrap:anywhere; line-height:1.55 }
		#qd-view .qd-error, #qd-view .cbi-value-field, #qd-view [data-rule] { overflow-wrap:anywhere; white-space:normal }
		#qd-view .cbi-section-create-name { max-width:100%; width:17rem }
		@media(max-width:900px) { #qd-view .qd-links { grid-template-columns:repeat(2,minmax(0,1fr)) } }
		@media(max-width:680px) {
			#qd-view .qd-metrics { grid-template-columns:repeat(2,1fr) }
			#qd-view .cbi-section-create>div:first-child { flex:1 1 10rem }
			#qd-view .cbi-section-create-name { width:100%; box-sizing:border-box }
			#qd-view .qd-name-help { flex-basis:100% }
			#qd-view tr.cbi-section-table-row[data-sid] { display:grid; grid-template-columns:minmax(0,1fr) auto; align-items:center; gap:.35rem .75rem; padding:.65rem 0 }
			#qd-view tr[data-sid] > td { grid-column:1/-1; width:auto!important; min-width:0!important; padding:.15rem .25rem }
			#qd-view tr[data-sid] > td.cbi-section-table-titles { grid-column:1; grid-row:1; font-size:1.05rem }
			#qd-view tr[data-sid] > td[data-name='enabled'] { grid-column:2; grid-row:1; display:flex; align-items:center; gap:.4rem }
			#qd-view tr[data-sid] > td[data-name='enabled']::before { margin:0 }
			#qd-view tr[data-sid] > td.cbi-section-actions > div { display:flex; gap:.5rem }
			#qd-view [data-manual], #qd-view [data-manual] button { min-width:0; white-space:normal }
			#qd-view [data-manual] details { text-align:left }
		}
		`;
		return map.render().then(formNode => {
			const root = E('div', { 'id': 'qd-view' }, [E('style', {}, css), E('h2', {}, '轻渡网关'), formNode]);
			let mounted = false;
			const refresh = async () => {
				if (!root.isConnected) {
					if (mounted) poll.remove(refresh);
					return;
				}
				mounted = true;
				if (!document.hidden) {
					state = await loadStatus();
					updateStatus(root, state);
				}
			};
			poll.add(refresh, 5);
			return root;
		});
	}
});
