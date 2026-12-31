// Cloudflare Worker - 简化版优选工具（支持 Clash 配置下拉选择 / 自定义远程远程配置文件）
// 逻辑：
// 1. 默认配置：使用 worker 自身的 Clash 生成逻辑
// 2. 内置配置：从 presetClashConfigMap 读取远程配置文件，交给订阅转换器 scu
// 3. 自定义配置：用户自行填写远程配置文件，交给订阅转换器 scu

let customPreferredIPs = [];
let customPreferredDomains = [];
let epd = true;
let epi = true;
let egi = true;
let ev = true;
let et = false;
let vm = false;
let scu = 'https://url.v1.mk/sub';

// 默认优选域名列表
const directDomains = [
  { domain: 'tel1.kisoul.org' },
  { domain: 'tel2.kisoul.org' },
  { domain: 'hkt1.kisoul.org' },
  { domain: 'hkt2.kisoul.org' },
  { domain: 'hku1.kisoul.org' }, 
  { domain: 'hku2.kisoul.org' },
  { domain: 'hkm1.kisoul.org' },
  { domain: 'hkm2.kisoul.org' },
  { domain: 'bn1.kisoul.org' },
  { domain: 'bn2.kisoul.org' },
  { domain: 'lgm1.kisoul.org' },
  { domain: 'lgm2.kisoul.org' },
  { domain: 'yg7.ygkkk.dpdns.org' },
  { domain: 'cn2us1.kisoul.org' },
  { domain: 'cn2us2.kisoul.org' },
  { domain: 'cloudflare.182682.xyz' },
  { domain: 'cookiebot.com' },
  { domain: 'cdn.2020111.xyz' },
  { domain: 'cf.0sm.com' },
  { domain: 'cf.090227.xyz' },
  { domain: 'www.decathlon.com' },
  { domain: 'cfip.1323123.xyz' },
  { domain: 'cloudflare-ip.mofashi.ltd' },
  { domain: 'cf.877771.xyz' },
  { domain: 'cloudflare-eth.com' },
  { domain: 'saas.sin.fan' },
  { domain: 'cfyx.aliyun.20237737.xyz' }
];

// 默认优选IP来源URL
const defaultIPURL = 'https://raw.githubusercontent.com/qwer-search/bestip/refs/heads/main/kejilandbestip.txt';

// 内置 远程配置文件 配置
const presetClashConfigMap = {
  acl_default: 'https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online.ini',
  acl_nospeed: 'https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Online_NoSpeed.ini',
  acl_mini: 'https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/config/ACL4SSR_Mini.ini',
  acl_Kisoul: 'https://raw.githubusercontent.com/Kisoul/Rulers/refs/heads/main/Kisoul.ini'
};

// UUID验证
function isValidUUID(str) {
  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return uuidRegex.test(str);
}

// 获取动态IP列表（支持IPv4/IPv6和运营商筛选）
async function fetchWetestIPs(ipv4Enabled = true, ipv6Enabled = true, ispMobile = true, ispUnicom = true, ispTelecom = true) {
  const v4Url = 'https://www.wetest.vip/page/cloudflare/address_v4.html';
  const v6Url = 'https://www.wetest.vip/page/cloudflare/address_v6.html';
  let results = [];

  try {
    const fetchPromises = [];
    fetchPromises.push(ipv4Enabled ? fetchAndParseWetest(v4Url) : Promise.resolve([]));
    fetchPromises.push(ipv6Enabled ? fetchAndParseWetest(v6Url) : Promise.resolve([]));

    const [ipv4List, ipv6List] = await Promise.all(fetchPromises);
    results = [].concat(ipv4List, ipv6List);

    if (results.length > 0) {
      results = results.filter(item => {
        const isp = item.isp || '';
        if (isp.includes('移动') && !ispMobile) return false;
        if (isp.includes('联通') && !ispUnicom) return false;
        if (isp.includes('电信') && !ispTelecom) return false;
        return true;
      });
    }

    return results.length > 0 ? results : [];
  } catch (e) {
    return [];
  }
}

// 新动态 IP API 沿用上游签名协议；地址可覆盖，失败时保留 wetest 回退。
async function md5Hex(value) {
  const digest = await crypto.subtle.digest('MD5', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

async function fetchDynamicIPs(ipv4Enabled, ipv6Enabled, ispMobile, ispUnicom, ispTelecom, params = new URLSearchParams()) {
  const options = [ipv4Enabled, ipv6Enabled, ispMobile, ispUnicom, ispTelecom];
  if (params.get('ipSource') === 'wetest') return fetchWetestIPs(...options);
  if (!ipv4Enabled && !ipv6Enabled) return [];
  try {
    const address = new URL(params.get('dynamicIPUrl') || 'https://api.uouin.com/index.php/index/Cloudflare');
    if (address.protocol !== 'https:') throw new Error('动态 IP API 必须使用 HTTPS');
    const time = String(Date.now());
    const inner = await md5Hex(atob('RGRsVHh0TjBzVU91'));
    address.searchParams.set('key', await md5Hex(inner + atob('NzBjbG91ZGZsYXJlYXBpa2V5') + time));
    address.searchParams.set('time', time);
    const response = await fetch(address.toString(), { headers: { 'User-Agent': 'Mozilla/5.0' }, signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error('动态 IP API HTTP ' + response.status);
    const data = await response.json();
    if (!data.data || typeof data.data !== 'object') throw new Error('动态 IP API 格式无效');
    const groups = { ctcc: ['电信', ispTelecom], cucc: ['联通', ispUnicom], cmcc: ['移动', ispMobile],
      bgp: ['多线', ispMobile || ispUnicom || ispTelecom], ipv6: ['IPv6', ispMobile || ispUnicom || ispTelecom] };
    const results = [], seen = new Set();
    for (const [key, [isp, include]] of Object.entries(groups)) {
      if (!include || (key === 'ipv6' ? !ipv6Enabled : !ipv4Enabled)) continue;
      const entries = data.data[key]?.info;
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        const ip = String(entry?.ip || '').trim().replace(/^\[|\]$/g, '');
        if (!ip || !/^[0-9a-fA-F:.]+$/.test(ip)) continue;
        try { new URL('https://' + (ip.includes(':') ? '[' + ip + ']' : ip)); } catch { continue; }
        if (ip.includes(':') ? !ipv6Enabled : !ipv4Enabled) continue;
        if (seen.has(ip)) continue;
        seen.add(ip);
        results.push({ ip, isp, colo: String(results.length + 1).padStart(2, '0') });
      }
    }
    if (results.length) return results;
  } catch (error) { console.warn('动态 IP API 失败，将尝试 wetest:', error.message); }
  return params.get('ipFallback') === 'no' ? [] : fetchWetestIPs(...options);
}

function getECHOptions(params) {
  if (params.get('ech') !== 'yes') return null;
  const domain = params.get('customECHDomain') || 'cloudflare-ech.com';
  if (!/^(?=.{1,253}$)[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/.test(domain)) throw new Error('ECH 查询域名无效');
  const dns = new URL(params.get('customDNS') || 'https://dns.alidns.com/dns-query');
  if (dns.protocol !== 'https:' || dns.username || dns.password || dns.hash) throw new Error('ECH DNS 必须为不含凭据的 HTTPS DoH 地址');
  return { domain, dns: dns.toString() };
}

function addECHToLink(link, ech) {
  if (link.startsWith('vmess://')) {
    const data = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(link.slice(8)), c => c.charCodeAt(0))));
    data.ech = ech.domain + '+' + ech.dns;
    return 'vmess://' + btoa(Array.from(new TextEncoder().encode(JSON.stringify(data)), byte => String.fromCharCode(byte)).join(''));
  }
  const url = new URL(link);
  url.searchParams.set('ech', ech.domain + '+' + ech.dns);
  return url.toString();
}

// 解析 wetest 页面
async function fetchAndParseWetest(url) {
  try {
    const response = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0' }, signal: AbortSignal.timeout(5000) });
    if (!response.ok) return [];

    const html = await response.text();
    const results = [];
    const rowRegex = /<tr[\s\S]*?<\/tr>/g;
    const cellRegex = /<td data-label="线路名称">(.+?)<\/td>[\s\S]*?<td data-label="优选地址">([\d.:a-fA-F]+)<\/td>[\s\S]*?<td data-label="数据中心">(.+?)<\/td>/;

    let match;
    while ((match = rowRegex.exec(html)) !== null) {
      const rowHtml = match[0];
      const cellMatch = rowHtml.match(cellRegex);
      if (cellMatch && cellMatch[1] && cellMatch[2]) {
        const colo = cellMatch[3] ? cellMatch[3].trim().replace(/<.*?>/g, '') : '';
        results.push({
          isp: cellMatch[1].trim().replace(/<.*?>/g, ''),
          ip: cellMatch[2].trim(),
          colo: colo
        });
      }
    }

    return results;
  } catch (e) {
    return [];
  }
}

// 整理成数组
async function 整理成数组(content) {
  let s = content.replace(/[\t"'\r\n]+/g, ',').replace(/,+/g, ',');
  if (s.startsWith(',')) s = s.slice(1);
  if (s.endsWith(',')) s = s.slice(0, -1);
  return s.split(',');
}

// 请求优选API
async function 请求优选API(urls, 默认端口 = '443', 超时时间 = 3000) {
  if (!urls || !urls.length) return [];
  const results = new Set();

  await Promise.allSettled(
    urls.map(async (url) => {
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 超时时间);
        const response = await fetch(url, { signal: controller.signal });
        clearTimeout(timeoutId);

        let text = '';
        try {
          const buffer = await response.arrayBuffer();
          const contentType = (response.headers.get('content-type') || '').toLowerCase();
          const charset = (contentType.match(/charset=([^\s;]+)/i) || [])[1] || '';

          let decoders = ['utf-8', 'gb2312'];
          if (charset && /gb|gbk|gb2312/i.test(charset)) {
            decoders = ['gb2312', 'utf-8'];
          }

          let decodeSuccess = false;
          for (const decoder of decoders) {
            try {
              const decoded = new TextDecoder(decoder).decode(buffer);
              if (decoded && decoded.length > 0 && !decoded.includes('\ufffd')) {
                text = decoded;
                decodeSuccess = true;
                break;
              }
            } catch (e) {}
          }

          if (!decodeSuccess) {
            text = await response.text();
          }

          if (!text || text.trim().length === 0) return;
        } catch (e) {
          return;
        }

        const lines = text.trim().split('\n').map(l => l.trim()).filter(Boolean);
        const isCSV = lines.length > 1 && lines[0].includes(',');
        const IPV6_PATTERN = /^[^\[\]]*:[^\[\]]*:[^\[\]]/;

        if (!isCSV) {
          lines.forEach(line => {
            const hashIndex = line.indexOf('#');
            const hostPart = hashIndex > -1 ? line.substring(0, hashIndex) : line;
            const remark = hashIndex > -1 ? line.substring(hashIndex) : '';

            let hasPort = false;
            if (hostPart.startsWith('[')) {
              hasPort = /\]:(\d+)$/.test(hostPart);
            } else {
              const colonIndex = hostPart.lastIndexOf(':');
              hasPort = colonIndex > -1 && /^\d+$/.test(hostPart.substring(colonIndex + 1));
            }

            const port = new URL(url).searchParams.get('port') || 默认端口;
            results.add(hasPort ? line : hostPart + ':' + port + remark);
          });
        } else {
          const headers = lines[0].split(',').map(h => h.trim());
          const dataLines = lines.slice(1);

          if (headers.includes('IP地址') && headers.includes('端口') && headers.includes('数据中心')) {
            const ipIdx = headers.indexOf('IP地址');
            const portIdx = headers.indexOf('端口');
            const remarkIdx = headers.indexOf('国家') > -1
              ? headers.indexOf('国家')
              : headers.indexOf('城市') > -1
                ? headers.indexOf('城市')
                : headers.indexOf('数据中心');
            const tlsIdx = headers.indexOf('TLS');

            dataLines.forEach(line => {
              const cols = line.split(',').map(c => c.trim());
              if (tlsIdx !== -1 && cols[tlsIdx] && cols[tlsIdx].toLowerCase() !== 'true') return;
              const wrappedIP = IPV6_PATTERN.test(cols[ipIdx]) ? '[' + cols[ipIdx] + ']' : cols[ipIdx];
              results.add(wrappedIP + ':' + cols[portIdx] + '#' + cols[remarkIdx]);
            });
          } else if (
            headers.some(h => h.includes('IP')) &&
            headers.some(h => h.includes('延迟')) &&
            headers.some(h => h.includes('下载速度'))
          ) {
            const ipIdx = headers.findIndex(h => h.includes('IP'));
            const delayIdx = headers.findIndex(h => h.includes('延迟'));
            const speedIdx = headers.findIndex(h => h.includes('下载速度'));
            const port = new URL(url).searchParams.get('port') || 默认端口;

            dataLines.forEach(line => {
              const cols = line.split(',').map(c => c.trim());
              const wrappedIP = IPV6_PATTERN.test(cols[ipIdx]) ? '[' + cols[ipIdx] + ']' : cols[ipIdx];
              results.add(wrappedIP + ':' + port + '#CF优选 ' + cols[delayIdx] + 'ms ' + cols[speedIdx] + 'MB/s');
            });
          }
        }
      } catch (e) {}
    })
  );

  return Array.from(results);
}

// 解析单行优选记录
function parsePreferredLine(line) {
  if (!line) return null;
  const s = String(line).trim();
  if (!s || s.startsWith('#') || s.startsWith('//')) return null;

  if (s.includes(',')) {
    const cols = s.split(',').map(c => c.trim());
    if (cols.length >= 2 && /^\d+$/.test(cols[1])) {
      const ipRaw = cols[0].replace(/^[\[]|[\]]$/g, '');
      const port = parseInt(cols[1], 10);
      if (!Number.isFinite(port) || port <= 0 || port >= 65536) return null;
      const cc = cols[2] ? cols[2] : '';
      const remark = cols.slice(3).join(',').trim();
      const name = (cc && remark) ? (cc + '-' + remark) : (remark || cc || ipRaw);
      return { ip: ipRaw, port: port, name: name };
    }
  }

  const m = s.match(/^(\[[^\]]+\]|[^:#]+):(\d+)(?:#(.*))?$/);
  if (m) {
    const ipRaw = m[1].replace(/[\[\]]/g, '');
    const port = parseInt(m[2], 10);
    if (!Number.isFinite(port) || port <= 0 || port >= 65536) return null;
    const remark = (m[3] || '').trim();
    return { ip: ipRaw, port: port, name: remark || ipRaw };
  }

  return null;
}

// 从 GitHub 获取优选 IP
async function fetchAndParseNewIPs(piu) {
  const url = piu || defaultIPURL;

  function isIPv4(s) {
    const parts = s.split('.');
    if (parts.length !== 4) return false;
    return parts.every(p => {
      if (!/^\d+$/.test(p)) return false;
      const n = Number(p);
      return n >= 0 && n <= 255;
    });
  }

  function isIPv6(s) {
    const v = s.replace(/^\[|\]$/g, '');
    return v.includes(':') && /^[0-9a-fA-F:]+$/.test(v);
  }

  function makeDefaultItem(ip) {
    const clean = ip.replace(/^\[|\]$/g, '').trim();
    if (!clean) return null;

    if (isIPv4(clean) || isIPv6(clean)) {
      return {
        ip: clean,
        port: 443,
        name: clean
      };
    }

    return null;
  }

  try {
    const response = await fetch(url);
    if (!response.ok) return [];

    const text = await response.text();
    const lines = text
      .replace(/\r/g, '\n')
      .split('\n')
      .map(s => s.trim())
      .filter(Boolean);

    const results = [];

    for (const line of lines) {
      if (!line || line.startsWith('#') || line.startsWith('//')) continue;

      // 1. 先走原来的解析逻辑，保证继续支持：
      //    IP:端口#备注
      //    IP,端口,地区,备注
      const parsed = parsePreferredLine(line);
      if (parsed) {
        results.push(parsed);
        continue;
      }

      // 2. 原格式解析失败后，再兼容一整行裸 IP：
      //    IP1,IP2,IP3
      const parts = line
        .split(/[，,;\s]+/)
        .map(s => s.trim())
        .filter(Boolean);

      for (const part of parts) {
        const item = makeDefaultItem(part);
        if (item) results.push(item);
      }
    }

    return results;
  } catch (e) {
    return [];
  }
}

// 生成 VLESS 链接
function generateLinksFromSource(list, user, workerDomain, disableNonTLS = false, customPath = '/', customPorts = [], transport = 'ws') {
  const CF_HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
  const CF_HTTPS_PORTS = [443, 2053, 2083, 2087, 2096, 8443];
  const defaultHttpsPorts = [443];
  const defaultHttpPorts = disableNonTLS ? [] : [80];
  const links = [];
  const wsPath = customPath || '/';
  const proto = 'vless';

  list.forEach(item => {
    let nodeNameBase = item.isp ? item.isp.replace(/\s/g, '_') : (item.name || item.domain || item.ip);
    if (item.colo && item.colo.trim()) {
      nodeNameBase = nodeNameBase + '-' + item.colo.trim();
    }

    const safeIP = item.ip.includes(':') ? '[' + item.ip + ']' : item.ip;
    let portsToGenerate = [];
    const useCustom = Array.isArray(customPorts) && customPorts.length > 0;

    if (useCustom) {
      customPorts.forEach(port => {
        const isHttp = CF_HTTP_PORTS.includes(port);
        const isHttps = CF_HTTPS_PORTS.includes(port);
        if (disableNonTLS && isHttp) return;
        if (isHttps) portsToGenerate.push({ port: port, tls: true });
        else if (isHttp) portsToGenerate.push({ port: port, tls: false });
        else portsToGenerate.push({ port: port, tls: true });
      });
    } else if (item.port) {
      const port = item.port;
      const isHttp = CF_HTTP_PORTS.includes(port);
      const isHttps = CF_HTTPS_PORTS.includes(port);
      if (disableNonTLS && isHttp) return;
      if (isHttps) portsToGenerate.push({ port: port, tls: true });
      else if (isHttp) portsToGenerate.push({ port: port, tls: false });
      else portsToGenerate.push({ port: port, tls: true });
    } else {
      defaultHttpsPorts.forEach(port => portsToGenerate.push({ port: port, tls: true }));
      defaultHttpPorts.forEach(port => portsToGenerate.push({ port: port, tls: false }));
    }

    portsToGenerate.forEach(({ port, tls }) => {
      if (tls) {
        const wsNodeName = nodeNameBase + '-' + port + '-' + transport.toUpperCase() + '-TLS';
        const wsParams = new URLSearchParams({
          encryption: 'none',
          security: 'tls',
          sni: workerDomain,
          fp: 'chrome',
          type: transport,
          host: workerDomain,
          path: wsPath
        });
        if (transport === 'xhttp') wsParams.set('mode', 'packet-up');
        links.push(proto + '://' + user + '@' + safeIP + ':' + port + '?' + wsParams.toString() + '#' + encodeURIComponent(wsNodeName));
      } else {
        const wsNodeName = nodeNameBase + '-' + port + '-' + transport.toUpperCase();
        const wsParams = new URLSearchParams({
          encryption: 'none',
          security: 'none',
          type: transport,
          host: workerDomain,
          path: wsPath
        });
        if (transport === 'xhttp') wsParams.set('mode', 'packet-up');
        links.push(proto + '://' + user + '@' + safeIP + ':' + port + '?' + wsParams.toString() + '#' + encodeURIComponent(wsNodeName));
      }
    });
  });

  return links;
}

// 生成 Trojan 链接
async function generateTrojanLinksFromSource(list, user, workerDomain, disableNonTLS = false, customPath = '/', customPorts = []) {
  const CF_HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
  const CF_HTTPS_PORTS = [443, 2053, 2083, 2087, 2096, 8443];
  const defaultHttpsPorts = [443];
  const defaultHttpPorts = disableNonTLS ? [] : [80];
  const links = [];
  const wsPath = customPath || '/';
  const password = user;

  list.forEach(item => {
    let nodeNameBase = item.isp ? item.isp.replace(/\s/g, '_') : (item.name || item.domain || item.ip);
    if (item.colo && item.colo.trim()) {
      nodeNameBase = nodeNameBase + '-' + item.colo.trim();
    }

    const safeIP = item.ip.includes(':') ? '[' + item.ip + ']' : item.ip;
    let portsToGenerate = [];
    const useCustom = Array.isArray(customPorts) && customPorts.length > 0;

    if (useCustom) {
      customPorts.forEach(port => {
        const isHttp = CF_HTTP_PORTS.includes(port);
        const isHttps = CF_HTTPS_PORTS.includes(port);
        if (disableNonTLS && isHttp) return;
        if (isHttps) portsToGenerate.push({ port: port, tls: true });
        else if (isHttp) portsToGenerate.push({ port: port, tls: false });
        else portsToGenerate.push({ port: port, tls: true });
      });
    } else if (item.port) {
      const port = item.port;
      const isHttp = CF_HTTP_PORTS.includes(port);
      const isHttps = CF_HTTPS_PORTS.includes(port);
      if (disableNonTLS && isHttp) return;
      if (isHttps) portsToGenerate.push({ port: port, tls: true });
      else if (isHttp) portsToGenerate.push({ port: port, tls: false });
      else portsToGenerate.push({ port: port, tls: true });
    } else {
      defaultHttpsPorts.forEach(port => portsToGenerate.push({ port: port, tls: true }));
      defaultHttpPorts.forEach(port => portsToGenerate.push({ port: port, tls: false }));
    }

    portsToGenerate.forEach(({ port, tls }) => {
      if (tls) {
        const wsNodeName = nodeNameBase + '-' + port + '-Trojan-WS-TLS';
        const wsParams = new URLSearchParams({
          security: 'tls',
          sni: workerDomain,
          fp: 'chrome',
          type: 'ws',
          host: workerDomain,
          path: wsPath
        });
        links.push('trojan://' + password + '@' + safeIP + ':' + port + '?' + wsParams.toString() + '#' + encodeURIComponent(wsNodeName));
      } else {
        const wsNodeName = nodeNameBase + '-' + port + '-Trojan-WS';
        const wsParams = new URLSearchParams({
          security: 'none',
          type: 'ws',
          host: workerDomain,
          path: wsPath
        });
        links.push('trojan://' + password + '@' + safeIP + ':' + port + '?' + wsParams.toString() + '#' + encodeURIComponent(wsNodeName));
      }
    });
  });

  return links;
}

// 生成 VMess 链接
function generateVMessLinksFromSource(list, user, workerDomain, disableNonTLS = false, customPath = '/', customPorts = []) {
  const CF_HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
  const CF_HTTPS_PORTS = [443, 2053, 2083, 2087, 2096, 8443];
  const defaultHttpsPorts = [443];
  const defaultHttpPorts = disableNonTLS ? [] : [80];
  const links = [];
  const wsPath = customPath || '/';

  list.forEach(item => {
    let nodeNameBase = item.isp ? item.isp.replace(/\s/g, '_') : (item.name || item.domain || item.ip);
    if (item.colo && item.colo.trim()) {
      nodeNameBase = nodeNameBase + '-' + item.colo.trim();
    }

    const safeIP = item.ip.includes(':') ? '[' + item.ip + ']' : item.ip;
    let portsToGenerate = [];
    const useCustom = Array.isArray(customPorts) && customPorts.length > 0;

    if (useCustom) {
      customPorts.forEach(port => {
        const isHttp = CF_HTTP_PORTS.includes(port);
        const isHttps = CF_HTTPS_PORTS.includes(port);
        if (disableNonTLS && isHttp) return;
        if (isHttps) portsToGenerate.push({ port: port, tls: true });
        else if (isHttp) portsToGenerate.push({ port: port, tls: false });
        else portsToGenerate.push({ port: port, tls: true });
      });
    } else if (item.port) {
      const port = item.port;
      const isHttp = CF_HTTP_PORTS.includes(port);
      const isHttps = CF_HTTPS_PORTS.includes(port);
      if (disableNonTLS && isHttp) return;
      if (isHttps) portsToGenerate.push({ port: port, tls: true });
      else if (isHttp) portsToGenerate.push({ port: port, tls: false });
      else portsToGenerate.push({ port: port, tls: true });
    } else {
      defaultHttpsPorts.forEach(port => portsToGenerate.push({ port: port, tls: true }));
      defaultHttpPorts.forEach(port => portsToGenerate.push({ port: port, tls: false }));
    }

    portsToGenerate.forEach(({ port, tls }) => {
      const vmessConfig = {
        v: '2',
        ps: tls ? (nodeNameBase + '-' + port + '-VMess-WS-TLS') : (nodeNameBase + '-' + port + '-VMess-WS'),
        add: safeIP,
        port: String(port),
        id: user,
        aid: '0',
        scy: 'auto',
        net: 'ws',
        type: 'none',
        host: workerDomain,
        path: wsPath,
        tls: tls ? 'tls' : 'none'
      };

      if (tls) {
        vmessConfig.sni = workerDomain;
        vmessConfig.fp = 'chrome';
      }

      const jsonStr = JSON.stringify(vmessConfig);
      const vmessBase64 = btoa(
        encodeURIComponent(jsonStr).replace(/%([0-9A-F]{2})/g, function (_, p1) {
          return String.fromCharCode('0x' + p1);
        })
      );
      links.push('vmess://' + vmessBase64);
    });
  });

  return links;
}

// Mihomo XHTTP treats Path as a URL path, unlike Xray's path/query split.
// Strip only the inherited numeric WS early-data option; reject other query/fragment input.
function normalizeMihomoXHTTPPath(value) {
  const path = String(value || '/');
  if (!path.startsWith('/') || path.includes('#')) throw new Error('Mihomo XHTTP 请使用以 / 开头且不含片段的纯路径');
  const q = path.indexOf('?');
  if (q < 0) return path;
  const params = new URLSearchParams(path.slice(q + 1));
  if ([...params].length && [...params].every(([key, value]) => key === 'ed' && /^\d+$/.test(value))) return path.slice(0, q) || '/';
  throw new Error('Mihomo XHTTP 不支持此路径查询参数，请填写纯路径，例如 / 或 /xhttp');
}

function getMihomoXHTTPOptions(params) {
  const mode = params.get('xhttpMode') || 'auto';
  const padding = params.get('xhttpPaddingBytes') || '100-1000';
  if (!['auto', 'stream-one', 'stream-up', 'packet-up'].includes(mode)) throw new Error('无效的 Mihomo XHTTP mode');
  const range = padding.split('-');
  if (range.length !== 2 || range.some(n => !/^\d+$/.test(n) || !Number.isSafeInteger(Number(n))) || Number(range[0]) > Number(range[1]) || Number(range[1]) > 1000000) throw new Error('无效的 XHTTP padding 范围');
  return { mode, padding };
}

// YAML 字符串转义
function escapeYamlString(str) {
  const s = String(str == null ? '' : str);
  return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}

// 生成 Clash 配置（默认方案）
function generateClashConfig(links, params = new URLSearchParams()) {
  const enabled = (name, fallback) => params.has(name)
    ? ['true', 'yes', '1'].includes(params.get(name).toLowerCase()) : fallback;
  const nativeOptions = params.get('client') !== 'stash';
  // Current Mihomo forces XUDP for VLESS unless packetaddr is selected.
  // Do not silently replace it with another server-dependent UDP encoding.
  if (nativeOptions && params.has('xudp') && !enabled('xudp', true) && enabled('udp', true)) {
    throw new Error('当前 Mihomo VLESS 实现不能单独关闭 XUDP；可关闭 UDP，或使用明确支持 packetaddr 的其他配置');
  }
  let yaml = 'port: 7890\n';
  yaml += 'socks-port: 7891\n';
  yaml += 'allow-lan: false\n';
  yaml += 'mode: rule\n';
  yaml += 'log-level: info\n\n';
  yaml += 'proxies:\n';

  const nodes = links.flatMap((link, index) => {
    if (!link.startsWith('vless://')) return [];
    const name = decodeURIComponent(link.split('#')[1] || ('节点' + (index + 1)));
    return [{ link, name }];
  });
  const reservedNames = new Set(nodes.map(node => node.name));
  const nextSuffix = new Map();
  const proxyNames = [];

  nodes.forEach(({ link, name: baseName }) => {
    let name = baseName;
    let suffix = nextSuffix.get(baseName) || 1;
    if (suffix > 1) {
      do {
        name = baseName + ' (' + suffix++ + ')';
      } while (reservedNames.has(name));
    }
    nextSuffix.set(baseName, Math.max(2, suffix));
    proxyNames.push(name);

    const server = (link.match(/@([^:]+):(\d+)/) || [])[1] || '';
    const port = (link.match(/@[^:]+:(\d+)/) || [])[1] || '443';
    const uuid = (link.match(/vless:\/\/([^@]+)@/) || [])[1] || '';
    const tls = link.includes('security=tls');
    const path = decodeURIComponent(((link.match(/path=([^&#]+)/) || [])[1]) || '/');
    const host = decodeURIComponent(((link.match(/host=([^&#]+)/) || [])[1]) || '');
    const sni = decodeURIComponent(((link.match(/sni=([^&#]+)/) || [])[1]) || '');

    yaml += '  - name: ' + escapeYamlString(name) + '\n';
    yaml += '    type: vless\n';
    yaml += '    server: ' + server + '\n';
    yaml += '    port: ' + port + '\n';
    yaml += '    uuid: ' + uuid + '\n';
    yaml += '    tls: ' + tls + '\n';
    if (nativeOptions) {
      if (params.has('udp')) yaml += '    udp: ' + enabled('udp', true) + '\n';
      if (params.has('tfo')) yaml += '    tfo: ' + enabled('tfo', true) + '\n';
      if (tls && params.has('scv')) yaml += '    skip-cert-verify: ' + enabled('scv', false) + '\n';
      if (params.has('xudp') && enabled('udp', true)) yaml += '    packet-encoding: xudp\n';
    }
    const isXHTTP = new URL(link).searchParams.get('type') === 'xhttp';
    if (isXHTTP) {
      yaml += '    network: xhttp\n';
      yaml += '    xhttp-opts:\n';
      yaml += '      path: ' + escapeYamlString(normalizeMihomoXHTTPPath(path)) + '\n';
      yaml += '      host: ' + escapeYamlString(host) + '\n';
      if (nativeOptions) {
        const options = getMihomoXHTTPOptions(params);
        yaml += '      mode: ' + options.mode + '\n';
        yaml += '      x-padding-bytes: ' + JSON.stringify(options.padding) + '\n';
      } else yaml += '      mode: packet-up\n';
    } else {
      yaml += '    network: ws\n';
      yaml += '    ws-opts:\n';
      yaml += '      path: ' + escapeYamlString(path) + '\n';
      yaml += '      headers:\n';
      yaml += '        Host: ' + escapeYamlString(host) + '\n';
    }
    if (sni) yaml += '    servername: ' + escapeYamlString(sni) + '\n';
    const ech = (link.match(/[?&]ech=([^&#]+)/) || [])[1];
    if (ech) {
      yaml += '    ech-opts:\n      enable: true\n      query-server-name: ' + escapeYamlString(decodeURIComponent(ech).split('+')[0]) + '\n';
    }
  });

  yaml += '\nproxy-groups:\n';
  yaml += '  - name: PROXY\n';
  yaml += '    type: select\n';
  yaml += '    proxies: [' + proxyNames.map(name => "'" + name.replace(/'/g, "''") + "'").join(', ') + ']\n';

  yaml += '\nrules:\n';
  yaml += '  - DOMAIN-SUFFIX,local,DIRECT\n';
  yaml += '  - IP-CIDR,127.0.0.0/8,DIRECT\n';
  yaml += '  - GEOIP,CN,DIRECT\n';
  yaml += '  - MATCH,PROXY\n';

  return params.get('client') === 'stash' ? yaml : applyMihomoDNS(yaml, getECHOptions(params));
}

// 生成 Surge 配置
function generateSurgeConfig(links) {
  const vlessLinks = links.filter(link => link.startsWith('vless://'));
  let config = '[Proxy]\n';

  vlessLinks.forEach((link, i) => {
    const name = decodeURIComponent((link.split('#')[1]) || ('节点' + (i + 1)));
    const server = (link.match(/@([^:]+):(\d+)/) || [])[1] || '';
    const port = (link.match(/@[^:]+:(\d+)/) || [])[1] || '443';
    const username = (link.match(/vless:\/\/([^@]+)@/) || [])[1] || '';
    const tls = link.includes('security=tls');
    const path = decodeURIComponent(((link.match(/path=([^&#]+)/) || [])[1]) || '/');
    const host = decodeURIComponent(((link.match(/host=([^&#]+)/) || [])[1]) || '');
    config += name + ' = vless, ' + server + ', ' + port + ', username=' + username + ', tls=' + tls + ', ws=true, ws-path=' + path + ', ws-headers=Host:' + host + '\n';
  });

  config += '\n[Proxy Group]\nPROXY = select, ' + vlessLinks.map((link, i) => decodeURIComponent((link.split('#')[1]) || ('节点' + (i + 1)))).join(', ') + '\n';
  return config;
}

// 生成 Quantumult 配置
function generateQuantumultConfig(links) {
  return btoa(links.join('\n'));
}

// 原生 sing-box 1.14 配置；复用生成后的节点，避免两套节点参数逻辑。
function generateSingBoxConfig(links, params) {
  const ech = getECHOptions(params);
  const enabled = (name, fallback = true) => params.has(name)
    ? ['true', 'yes', '1'].includes(params.get(name).toLowerCase()) : fallback;
  const tags = new Set(['PROXY', 'AUTO', 'DIRECT']);
  const nodes = links.map(link => {
    let type, server, port, credential, name, tls, sni, fingerprint, host, path;
    if (link.startsWith('vmess://')) {
      const bytes = Uint8Array.from(atob(link.slice(8)), c => c.charCodeAt(0));
      const v = JSON.parse(new TextDecoder().decode(bytes));
      type = 'vmess'; server = v.add; port = Number(v.port); credential = v.id;
      name = v.ps; tls = v.tls === 'tls'; sni = v.sni || v.host;
      fingerprint = v.fp; host = v.host; path = v.path || '/';
    } else {
      const v = new URL(link);
      type = v.protocol.slice(0, -1); server = v.hostname; port = Number(v.port);
      credential = decodeURIComponent(v.username); name = decodeURIComponent(v.hash.slice(1));
      tls = v.searchParams.get('security') === 'tls';
      sni = v.searchParams.get('sni'); fingerprint = v.searchParams.get('fp');
      host = v.searchParams.get('host'); path = v.searchParams.get('path') || '/';
    }
    server = server.replace(/^\[|\]$/g, '');
    if (!['vless', 'trojan', 'vmess'].includes(type) || !server || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('无效的 sing-box 节点');
    }
    const baseTag = name || server + ':' + port;
    let tag = baseTag, suffix = 2;
    while (tags.has(tag)) tag = baseTag + ' (' + suffix++ + ')';
    tags.add(tag);
    const transport = { type: 'ws', path, headers: host ? { Host: host } : {} };
    // Xray 的 ?ed= 参数在 sing-box 中需要转换成独立的早期数据字段。
    const wsUrl = new URL(path, 'https://ws.invalid');
    const earlyData = wsUrl.searchParams.get('ed');
    if (earlyData !== null && /^\d+$/.test(earlyData) && Number(earlyData) > 0) {
      wsUrl.searchParams.delete('ed');
      transport.path = wsUrl.pathname + wsUrl.search + wsUrl.hash;
      transport.max_early_data = Number(earlyData);
      transport.early_data_header_name = 'Sec-WebSocket-Protocol';
    }
    const node = { type, tag, server, server_port: port, transport,
      tcp_fast_open: enabled('tfo'), domain_resolver: 'dns-direct' };
    if (type === 'trojan') node.password = credential;
    else node.uuid = credential;
    if (type === 'vmess') { node.security = 'auto'; node.alter_id = 0; }
    if (!enabled('udp')) node.network = 'tcp';
    if (type === 'vless') node.packet_encoding = enabled('udp') && enabled('xudp') ? 'xudp' : '';
    if (tls) {
      node.tls = { enabled: true, server_name: sni || host || server,
        insecure: enabled('scv', false) };
      if (fingerprint) node.tls.utls = { enabled: true, fingerprint };
      if (ech) node.tls.ech = { enabled: true, query_server_name: ech.domain };
    }
    return node;
  });
  if (!nodes.length) throw new Error('没有可用节点');
  const nodeTags = nodes.map(node => node.tag);
  const config = {
    log: { level: 'info', timestamp: true },
    dns: {
      servers: [
        { type: 'local', tag: 'dns-direct' },
        { type: 'https', tag: 'dns-proxy', server: '1.1.1.1', path: '/dns-query', detour: 'PROXY' }
      ],
      final: 'dns-proxy', strategy: params.get('ipv6') === 'no' ? 'ipv4_only' : 'prefer_ipv4'
    },
    inbounds: [{ type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30'],
      auto_route: true, strict_route: true, stack: 'mixed' }],
    outbounds: [
      { type: 'selector', tag: 'PROXY', outbounds: ['AUTO', ...nodeTags, 'DIRECT'], default: 'AUTO' },
      { type: 'urltest', tag: 'AUTO', outbounds: nodeTags,
        url: 'https://www.gstatic.com/generate_204', interval: '3m', tolerance: 50 },
      { type: 'direct', tag: 'DIRECT', domain_resolver: 'dns-direct' },
      ...nodes
    ],
    route: { auto_detect_interface: true, default_domain_resolver: 'dns-direct',
      rules: [
        { protocol: 'dns', action: 'hijack-dns' },
        { ip_is_private: true, action: 'route', outbound: 'DIRECT' }
      ], final: 'PROXY' }
  };
  if (ech) {
    const dns = new URL(ech.dns);
    config.dns.servers.push({ type: 'https', tag: 'dns-ech', server: dns.hostname,
      server_port: Number(dns.port || 443), path: dns.pathname + dns.search, domain_resolver: 'dns-direct' });
    // ECH 配置查询走直连 DoH，避免建立代理之前又依赖代理的循环。
    config.dns.rules = [{ domain: [ech.domain], query_type: ['HTTPS'], action: 'route', server: 'dns-ech' }];
  }
  return JSON.stringify(config, null, 2);
}

// 有限缓存远程模板/规则，避免每次刷新重复下载；失败不缓存。
const singBoxTemplateCache = new Map();
async function fetchSingBoxTemplateText(address) {
  if (new URL(address).protocol !== 'https:') throw new Error('模板和规则地址必须使用 HTTPS');
  const cached = singBoxTemplateCache.get(address);
  if (cached && cached.expires > Date.now()) return cached.text;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch(address, { signal: controller.signal });
    if (!response.ok) throw new Error('远程文件 HTTP ' + response.status + ': ' + address);
    const text = await response.text();
    if (singBoxTemplateCache.size >= 64) singBoxTemplateCache.delete(singBoxTemplateCache.keys().next().value);
    singBoxTemplateCache.set(address, { text, expires: Date.now() + 300000 });
    return text;
  } finally { clearTimeout(timer); }
}

async function applySingBoxTemplate(config, params) {
  const mode = params.get('config_mode');
  if (mode && mode !== 'default' && !presetClashConfigMap[mode] && !params.get('config')) throw new Error('未知模板模式: ' + mode);
  const templateUrl = params.get('config') || presetClashConfigMap[params.get('config_mode')];
  if (!templateUrl) return { config, skipped: 0 };
  const ini = await fetchSingBoxTemplateText(templateUrl);
  const groupDefs = [], ruleDefs = [];
  let customSection = false;
  for (const raw of ini.split(/\r?\n/)) {
    const line = raw.trim().replace(/^\uFEFF/, '');
    if (!line || /^[;#]/.test(line)) continue;
    if (line.startsWith('[')) { customSection = line.toLowerCase() === '[custom]'; continue; }
    if (!customSection) continue;
    if (line.startsWith('custom_proxy_group=')) groupDefs.push(line.slice(19).split('`'));
    if (line.startsWith('ruleset=')) {
      const value = line.slice(8), comma = value.indexOf(',');
      if (comma < 0) throw new Error('无效 ruleset 定义');
      ruleDefs.push({ policy: value.slice(0, comma).trim(), source: value.slice(comma + 1).trim() });
    }
  }
  if (!groupDefs.length || !ruleDefs.length) throw new Error('模板缺少 [custom] 分组或 ruleset');
  const names = new Set(['DIRECT', 'REJECT']);
  for (const [name, type] of groupDefs) {
    if (!name || names.has(name)) throw new Error('重复或保留的分组名称: ' + name);
    if (!['select', 'url-test'].includes(type)) throw new Error('暂不支持分组类型: ' + type);
    names.add(name);
  }
  const nodes = config.outbounds.filter(node => ['vless', 'trojan', 'vmess'].includes(node.type));
  for (const node of nodes) {
    const base = node.tag; let suffix = 2;
    while (names.has(node.tag)) node.tag = base + ' (' + suffix++ + ')';
    names.add(node.tag);
  }
  const groups = groupDefs.map(parts => {
    const [tag, type] = parts;
    const filters = type === 'url-test' ? parts.slice(2, -2) : parts.slice(2);
    const choices = [];
    for (const filter of filters) {
      if (filter.startsWith('[]')) {
        const choice = filter.slice(2);
        if (!names.has(choice)) throw new Error('未知分组引用: ' + choice);
        choices.push(choice);
      } else {
        const regex = new RegExp(filter);
        choices.push(...nodes.filter(node => regex.test(node.tag)).map(node => node.tag));
      }
    }
    const outbounds = [...new Set(choices)];
    if (!outbounds.length) throw new Error('分组没有匹配节点: ' + tag);
    if (type === 'select') return { type: 'selector', tag, outbounds, default: outbounds[0] };
    const timing = parts[parts.length - 1].split(',');
    const seconds = Number(timing[0]), tolerance = Number(timing[2] || 50);
    if (!Number.isFinite(seconds) || seconds <= 0 || !Number.isFinite(tolerance) || tolerance < 0) throw new Error('无效测速参数');
    return { type: 'urltest', tag, outbounds, url: parts[parts.length - 2], interval: seconds + 's', tolerance };
  });
  const groupMap = new Map(groups.map(group => [group.tag, group]));
  function checkCycles(tag, path = new Set()) {
    if (!groupMap.has(tag)) return;
    if (path.has(tag)) throw new Error('分组循环引用: ' + tag);
    for (const child of groupMap.get(tag).outbounds) checkCycles(child, new Set([...path, tag]));
  }
  groups.forEach(group => checkCycles(group.tag));
  const sources = [...new Set(ruleDefs.map(rule => rule.source).filter(source => !source.startsWith('[]')))];
  if (sources.length > 40) throw new Error('远程规则来源不能超过 40 个');
  const texts = new Map();
  // 分批请求限制并发数，同时保持后续路由规则的模板顺序。
  for (let index = 0; index < sources.length; index += 4) {
    await Promise.all(sources.slice(index, index + 4).map(async source => {
      texts.set(source, await fetchSingBoxTemplateText(source));
    }));
  }
  const rules = [{ action: 'sniff' }, { protocol: 'dns', action: 'hijack-dns' },
    { action: 'resolve', server: 'dns-proxy' }];
  const ruleSets = [];
  let final = groups[0].tag, skipped = 0;
  for (const definition of ruleDefs) {
    if (!names.has(definition.policy)) throw new Error('未知规则分组: ' + definition.policy);
    const buckets = {};
    const lines = definition.source.startsWith('[]') ? [definition.source.slice(2)] : texts.get(definition.source).split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || /^[#;]/.test(line)) continue;
      const [kind, value] = line.split(',').map(part => part.trim());
      if (kind === 'FINAL' || kind === 'MATCH') { final = definition.policy; continue; }
      // URL 路径是 HTTP 应用层信息，无法在 TUN 路由中等价匹配。
      if (kind === 'URL-REGEX') { skipped++; continue; }
      if (kind === 'GEOIP') {
        if (value === 'LAN' || value === 'private') buckets.ip_is_private = true;
        else {
          if (!/^[a-z]{2}$/i.test(value)) throw new Error('不支持 GEOIP: ' + value);
          const geo = JSON.parse(await fetchSingBoxTemplateText('https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/' + value.toLowerCase() + '.json'));
          for (const rule of geo.rules || []) if (rule.ip_cidr) (buckets.ip_cidr ||= []).push(...rule.ip_cidr);
        }
        continue;
      }
      const field = { 'DOMAIN': 'domain', 'DOMAIN-SUFFIX': 'domain_suffix', 'DOMAIN-KEYWORD': 'domain_keyword',
        'IP-CIDR': 'ip_cidr', 'IP-CIDR6': 'ip_cidr', 'PROCESS-NAME': 'process_name' }[kind];
      if (!field || !value) throw new Error('暂不支持规则: ' + line);
      (buckets[field] ||= []).push(field === 'domain_suffix' ? value.replace(/^\./, '') : value);
    }
    const headless = Object.entries(buckets).map(([field, values]) => ({ [field]: Array.isArray(values) ? [...new Set(values)] : values }));
    if (headless.length) {
      const tag = 'template-rule-' + ruleSets.length;
      ruleSets.push({ type: 'inline', tag, rules: headless });
      rules.push({ rule_set: tag, action: 'route', outbound: definition.policy });
    }
  }
  config.outbounds = [...groups, { type: 'direct', tag: 'DIRECT', domain_resolver: 'dns-direct' },
    { type: 'block', tag: 'REJECT' }, ...nodes];
  config.dns.servers.find(server => server.tag === 'dns-proxy').detour = groups[0].tag;
  config.route.rules = rules;
  config.route.rule_set = ruleSets;
  config.route.final = final;
  config.experimental = { cache_file: { enabled: true }, clash_api: {} };
  return { config, skipped };
}

// 生成订阅内容
async function handleSubscriptionRequest(request, user, customDomain, piu, ipv4Enabled, ipv6Enabled, ispMobile, ispUnicom, ispTelecom, evEnabled, etEnabled, vmEnabled, disableNonTLS, customPath, customPorts = []) {
  const url = new URL(request.url);
  let ech;
  try { ech = getECHOptions(url.searchParams); } catch (error) {
    return new Response(error.message, { status: 400 });
  }
  if (ech) disableNonTLS = true;
  // 每次请求独立读取来源开关，避免并发订阅互相覆盖全局状态。
  const epd = url.searchParams.get('epd') !== 'no';
  const epi = url.searchParams.get('epi') !== 'no';
  const egi = url.searchParams.get('egi') !== 'no';
  const finalLinks = [];
  const workerDomain = url.hostname;
  const nodeDomain = customDomain || url.hostname;
  const target = url.searchParams.get('target') || 'base64';
  const wsPath = customPath || '/';
  // Unknown clients and every converter path use WS. Explicit capability confirmation is required.
  let transport = 'ws';
  const requestedXHTTP = url.searchParams.get('transport') === 'xhttp';
  const confirmedXHTTP = url.searchParams.get('xhttpReady') === 'yes';
  if (requestedXHTTP && confirmedXHTTP) {
    const client = url.searchParams.get('client');
    const rawCompatible = ['v2ray', 'v2rayng', 'shadowrocket'].includes(client);
    const yamlCompatible = ['mihomo', 'stash'].includes(client);
    if (target === 'base64' && rawCompatible) transport = 'xhttp';
    if (target === 'clash' && yamlCompatible) transport = 'xhttp';
  }

  async function addNodesFromList(list) {
    const useVL = evEnabled;

    if (useVL) finalLinks.push(...generateLinksFromSource(list, user, nodeDomain, disableNonTLS, wsPath, customPorts, transport));
    if (etEnabled) finalLinks.push(...await generateTrojanLinksFromSource(list, user, nodeDomain, disableNonTLS, wsPath, customPorts));
    if (vmEnabled) finalLinks.push(...generateVMessLinksFromSource(list, user, nodeDomain, disableNonTLS, wsPath, customPorts));
  }

  if (!evEnabled && !etEnabled && !vmEnabled) return new Response('请至少选择一个协议', { status: 400 });

  await addNodesFromList([{ ip: workerDomain, isp: '原生地址' }]);

  if (epd) {
    const domainList = directDomains.map(d => ({ ip: d.domain, isp: d.name || d.domain }));
    await addNodesFromList(domainList);
  }

  if (epi) {
    try {
      const dynamicIPList = await fetchDynamicIPs(ipv4Enabled, ipv6Enabled, ispMobile, ispUnicom, ispTelecom, url.searchParams);
      if (dynamicIPList.length > 0) await addNodesFromList(dynamicIPList);
    } catch (error) {
      console.error('获取动态IP失败:', error);
    }
  }

  if (egi) {
    try {
      if (piu && piu.toLowerCase().startsWith('https://')) {
        const newIPList = await fetchAndParseNewIPs(piu);
        if (newIPList.length > 0) {
          await addNodesFromList(newIPList);
        } else {
          const apiIPs = await 请求优选API([piu]);
          if (apiIPs && apiIPs.length > 0) {
            const ipList = apiIPs.map(parsePreferredLine).filter(Boolean);
            if (ipList.length > 0) await addNodesFromList(ipList);
          }
        }
      } else if (piu && piu.includes('\n')) {
        const fullList = await 整理成数组(piu);
        const apiUrls = [];
        const prefIPs = [];

        for (const item of fullList) {
          if (item.toLowerCase().startsWith('https://')) apiUrls.push(item);
          else if (!item.toLowerCase().includes('://')) prefIPs.push(item);
        }

        if (apiUrls.length > 0) {
          const apiIPs = await 请求优选API(apiUrls);
          prefIPs.push(...apiIPs);
        }

        if (prefIPs.length > 0) {
          const ipList = prefIPs.map(parsePreferredLine).filter(Boolean);
          if (ipList.length > 0) await addNodesFromList(ipList);
        }
      } else {
        const newIPList = await fetchAndParseNewIPs(piu);
        if (newIPList.length > 0) await addNodesFromList(newIPList);
      }
    } catch (error) {
      console.error('获取优选IP失败:', error);
    }
  }

  if (finalLinks.length === 0) {
    if (ech) return new Response('ECH 已开启，但所选端口没有 TLS 节点', { status: 400 });
    return new Response('没有可用节点，请检查协议、端口及仅 TLS 设置', { status: 400 });
  }

  let subscriptionContent;
  if (ech) for (let index = 0; index < finalLinks.length; index++) finalLinks[index] = addECHToLink(finalLinks[index], ech);
  let contentType = 'text/plain; charset=utf-8';

  switch ((target || '').toLowerCase()) {
    case 'sing-box':
      try {
        const result = await applySingBoxTemplate(JSON.parse(generateSingBoxConfig(finalLinks, url.searchParams)), url.searchParams);
        subscriptionContent = JSON.stringify(result.config, null, 2);
        if (result.skipped) console.warn('sing-box 模板忽略 URL-REGEX 条目:', result.skipped);
      } catch (error) {
        return new Response('sing-box 模板转换失败: ' + error.message, { status: 422,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
      }
      contentType = 'application/json; charset=utf-8';
      break;
    case 'clash':
    case 'clashr':
      try { subscriptionContent = generateClashConfig(finalLinks, url.searchParams); }
      catch (error) { return new Response('Clash DNS 配置失败: ' + error.message, { status: 422 }); }
      contentType = 'text/yaml; charset=utf-8';
      break;
    case 'surge':
    case 'surge2':
    case 'surge3':
    case 'surge4':
      subscriptionContent = generateSurgeConfig(finalLinks);
      break;
    case 'quantumult':
    case 'quanx':
      subscriptionContent = generateQuantumultConfig(finalLinks);
      break;
    default:
      subscriptionContent = btoa(finalLinks.join('\n'));
  }

  return new Response(subscriptionContent, {
    headers: {
      'Content-Type': contentType,
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0'
    }
  });
}

// 生成主页
function generateHomePage(scuValue) {
  const realScu = scuValue || 'https://url.v1.mk/sub';

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
  <title>服务器优选工具</title>
  <style>
    * {
      margin: 0;
      padding: 0;
      box-sizing: border-box;
      -webkit-tap-highlight-color: transparent;
    }

    body {
      font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Display', 'SF Pro Text', 'Helvetica Neue', Arial, sans-serif;
      background: linear-gradient(180deg, #f5f5f7 0%, #ffffff 50%, #fafafa 100%);
      color: #1d1d1f;
      min-height: 100vh;
      padding: env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left);
      overflow-x: hidden;
    }

    .container {
      max-width: 600px;
      margin: 0 auto;
      padding: 20px;
    }

    .header {
      text-align: center;
      padding: 48px 20px 32px;
    }

    .header h1 {
      font-size: 40px;
      font-weight: 700;
      letter-spacing: -0.3px;
      margin-bottom: 8px;
      line-height: 1.1;
    }

    .header p {
      font-size: 17px;
      color: #86868b;
    }

    .card {
      background: rgba(255,255,255,0.75);
      backdrop-filter: blur(30px) saturate(200%);
      -webkit-backdrop-filter: blur(30px) saturate(200%);
      border-radius: 24px;
      padding: 28px;
      margin-bottom: 20px;
      box-shadow: 0 4px 24px rgba(0,0,0,0.06), 0 1px 3px rgba(0,0,0,0.05);
      border: 0.5px solid rgba(0,0,0,0.06);
    }

    .form-group {
      margin-bottom: 24px;
    }

    .form-group:last-child {
      margin-bottom: 0;
    }

    .form-group label {
      display: block;
      font-size: 13px;
      font-weight: 600;
      color: #86868b;
      margin-bottom: 8px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }

    .form-group input,
    .form-group textarea,
    .form-group select {
      width: 100%;
      padding: 14px 16px;
      font-size: 17px;
      font-weight: 400;
      color: #1d1d1f;
      background: rgba(142,142,147,0.12);
      border: 2px solid transparent;
      border-radius: 12px;
      outline: none;
      transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      -webkit-appearance: none;
      appearance: none;
    }

    .form-group input:focus,
    .form-group textarea:focus,
    .form-group select:focus {
      background: rgba(142,142,147,0.16);
      border-color: #007AFF;
      transform: scale(1.005);
    }

    .form-group input::placeholder,
    .form-group textarea::placeholder {
      color: #86868b;
    }

    .form-group small {
      display: block;
      margin-top: 8px;
      color: #86868b;
      font-size: 13px;
      line-height: 1.4;
    }

    .list-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 16px 0;
      min-height: 52px;
      cursor: pointer;
      border-bottom: 0.5px solid rgba(0,0,0,0.08);
      transition: background-color 0.15s ease;
    }

    .list-item:last-child {
      border-bottom: none;
    }

    .list-item:active {
      background-color: rgba(142,142,147,0.08);
      margin: 0 -28px;
      padding-left: 28px;
      padding-right: 28px;
    }

    .list-item-label {
      font-size: 17px;
      font-weight: 400;
      color: #1d1d1f;
      flex: 1;
    }

    .list-item-description {
      font-size: 13px;
      color: #86868b;
      margin-top: 4px;
      line-height: 1.4;
    }

    .switch {
      position: relative;
      width: 51px;
      height: 31px;
      background: rgba(142,142,147,0.3);
      border-radius: 16px;
      transition: background 0.3s cubic-bezier(0.4, 0, 0.2, 1);
      cursor: pointer;
      flex-shrink: 0;
    }

    .switch.active {
      background: #34C759;
    }

    .switch::after {
      content: '';
      position: absolute;
      top: 2px;
      left: 2px;
      width: 27px;
      height: 27px;
      background: #ffffff;
      border-radius: 50%;
      transition: transform 0.3s cubic-bezier(0.4, 0, 0.2, 1);
      box-shadow: 0 2px 6px rgba(0,0,0,0.15), 0 1px 2px rgba(0,0,0,0.1);
    }

    .switch.active::after {
      transform: translateX(20px);
    }

    .result-url {
      display: none;
      margin-top: 12px;
      padding: 12px;
      background: rgba(0,122,255,0.1);
      border-radius: 8px;
      font-size: 13px;
      color: #007aff;
      word-break: break-all;
    }

    .client-btn {
      padding: 12px 16px;
      font-size: 14px;
      font-weight: 500;
      color: #007AFF;
      background: rgba(0,122,255,0.1);
      border: 1px solid rgba(0,122,255,0.2);
      border-radius: 12px;
      cursor: pointer;
      transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      min-width: 0;
    }

    .client-btn:active {
      transform: scale(0.97);
      background: rgba(0,122,255,0.2);
    }

    .checkbox-label {
      display: inline-flex;
      align-items: center;
      gap: 12px;
      cursor: pointer;
      font-size: 17px;
      user-select: none;
      -webkit-user-select: none;
      padding: 8px 0;
    }

    .checkbox-label input[type="checkbox"] {
      width: 22px;
      height: 22px;
      margin: 0;
      cursor: pointer;
      appearance: auto;
      -webkit-appearance: checkbox;
      accent-color: #007AFF;
      flex-shrink: 0;
    }

    .checkbox-label span {
      cursor: pointer;
      color: #1d1d1f;
    }

    .footer {
      text-align: center;
      padding: 32px 20px;
      color: #86868b;
      font-size: 13px;
    }

    @media (prefers-color-scheme: dark) {
      body {
        background: linear-gradient(180deg, #000000 0%, #1c1c1e 50%, #2c2c2e 100%);
        color: #f5f5f7;
      }

      .card {
        background: rgba(28,28,30,0.75);
        border: 0.5px solid rgba(255,255,255,0.12);
      }

      .form-group input,
      .form-group textarea,
      .form-group select {
        background: rgba(142,142,147,0.2);
        color: #f5f5f7;
      }

      .form-group input:focus,
      .form-group textarea:focus,
      .form-group select:focus {
        background: rgba(142,142,147,0.25);
        border-color: #5ac8fa;
      }

      .list-item {
        border-bottom-color: rgba(255,255,255,0.1);
      }

      .list-item-label,
      .checkbox-label span {
        color: #f5f5f7;
      }

      .client-btn {
        background: rgba(0,122,255,0.15) !important;
        border-color: rgba(0,122,255,0.3) !important;
        color: #5ac8fa !important;
      }
    }
    :root { --accent:#2563eb; --ink:#17243b; --muted:#64748b; --panel:#fff; --field:#f3f6fb; --line:#e5ebf3; }
    body { background:radial-gradient(ellipse at top left,#e6f1ff 0,transparent 48%),#f5f7fb; color:var(--ink); }
    .container { max-width:780px; padding:24px 20px; }
    .header { text-align:left; padding:28px 4px 32px; }
    .header h1 { font-size:34px; letter-spacing:-1px; color:var(--ink); }
    .header p { color:var(--muted); line-height:1.7; }
    .eyebrow { color:var(--accent); font-size:12px; font-weight:700; letter-spacing:2px; margin-bottom:12px; }
    .card { background:var(--panel); border:1px solid var(--line); box-shadow:0 12px 40px rgba(28,54,90,.05); border-radius:24px; padding:28px; }
    .section-title { display:flex; align-items:center; gap:10px; margin:24px 0 16px; padding-top:20px; border-top:1px solid var(--line); font-size:17px; font-weight:650; color:var(--ink); }
    .section-title:first-child { margin-top:0; padding-top:0; border:0; }
    .section-title span { display:grid; place-items:center; width:26px; height:26px; border-radius:8px; background:#eaf1ff; color:var(--accent); font-size:12px; }
    .form-group label { color:var(--ink); font-size:14px; font-weight:600; }
    .form-group input,.form-group select,.form-group textarea { background:var(--field); border:1px solid var(--line); border-radius:12px; color:var(--ink); font-size:15px; }
    .form-group input:focus,.form-group select:focus,.form-group textarea:focus { outline:2px solid #bfdbfe; border-color:var(--accent); }
    .form-group small,.list-item-description { color:var(--muted); line-height:1.6; }
    .list-item { gap:20px; border-color:var(--line); }
    .list-item-label { color:var(--ink); font-size:15px; font-weight:550; }
    .list-item:active { margin:0; padding:16px 0; }
    .switch.active { background:var(--accent); }
    .switch:focus-visible { outline:3px solid #93c5fd; outline-offset:4px; }
    .list-item.is-disabled { opacity:.48; cursor:not-allowed; }
    .option-reason { color:var(--muted); font-size:12px; margin-top:5px; line-height:1.5; }
    .form-group input:disabled,.form-group select:disabled { opacity:.5; cursor:not-allowed; }
    .client-btn { background:#eff5ff; color:var(--accent); border-color:#d8e5ff; border-radius:12px; min-height:44px; }
    .client-btn:hover,.client-btn.selected { color:white!important; background:var(--accent)!important; border-color:var(--accent)!important; }
    .result-url { background:#edf8f5; color:#146b52; border:1px solid #cce9df; padding:16px; line-height:1.6; }
    .context-note { background:var(--field); border:1px solid var(--line); border-radius:12px; padding:12px 14px; color:var(--muted); font-size:13px; line-height:1.6; margin:12px 0; }
    .card { padding:0; overflow:hidden; }
    .settings-section { padding:26px 28px; border-bottom:1px solid var(--line); }
    .settings-section:last-child { border-bottom:0; }
    .settings-section h2 { margin:0 0 6px; font-size:18px; color:var(--ink); }
    .section-caption { margin:0 0 20px; font-size:13px; color:var(--muted); line-height:1.7; }
    .settings-section .form-group { margin-bottom:18px; }
    .settings-section .form-group:last-child { margin-bottom:0; }
    .settings-section .form-group>label { display:block; margin-bottom:8px; text-transform:none; letter-spacing:0; }
    .settings-section .list-item { padding:14px 0; }
    .linked-panel { padding:18px; margin:14px 0; background:var(--field); border:1px solid var(--line); border-radius:14px; }
    .linked-panel .form-group input,.linked-panel select { background:var(--panel); }
    .linked-panel input+label { margin-top:16px; }
    .linked-panel .checkbox-label { display:flex; font-size:13px; gap:9px; padding:10px 0 0; }
    .linked-panel .checkbox-label input { width:18px; height:18px; }
    .settings-section .form-group>label.fallback-option { display:flex; align-items:center; gap:9px; }
    .settings-section .form-group>label.fallback-option input { margin:0; flex-shrink:0; }
    .advanced-field { margin:14px 0 8px; }
    .advanced-field summary { color:var(--muted); font-size:13px; cursor:pointer; padding:5px 0; }
    .advanced-field input { margin-top:10px; }
    .state-badge { display:inline-flex; align-items:center; gap:6px; padding:5px 9px; border-radius:7px; background:#e9f3ff; color:var(--accent); font-size:12px; font-weight:600; margin-top:8px; }
    .state-badge:empty { display:none; }
    .generate-button { width:100%; padding:15px 20px; border:0; border-radius:12px; color:white; background:var(--accent); font-size:16px; font-weight:650; cursor:pointer; margin:12px 0 0; }
    .generate-button:hover { background:#1d4ed8; }
    .converter-panel { margin-top:22px; }
    .converter-panel>summary { font-size:14px; color:var(--muted); cursor:pointer; padding:12px 0; }
    .source-note { font-size:12px; color:var(--muted); margin-top:10px; line-height:1.6; }
    [hidden] { display:none!important; }
    @media(max-width:520px) { .card { padding:0; } .settings-section { padding:22px 20px; } .linked-panel { padding:15px; } }
    @media(max-width:520px) { .container { padding:12px; } .card { padding:20px; } .header h1 { font-size:28px; } .header { padding:20px 6px; } }
    @media(prefers-color-scheme:dark) { :root { --ink:#e5edf9; --muted:#9cabc0; --panel:#172237; --field:#202e45; --line:#2c3b53; } body { background:radial-gradient(ellipse at top left,#1a345a 0,transparent 48%),#101a2b; } .section-title span { background:#243c60; } .result-url { background:#163b35; color:#93ddc4; border-color:#27554a; } }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="eyebrow">SOS · SUBSCRIPTION STUDIO</div>
      <h1>连接，从这里开始</h1>
      <p>选择节点来源与分流方案，为你的客户端生成订阅。</p>
    </div>

    <div class="card">
      <div class="section-title"><span>01</span>连接信息</div>
      <div class="form-group">
        <label>域名</label>
        <input type="text" id="domain" placeholder="请输入您的域名">
      </div>

      <div class="form-group">
        <label>UUID/Password</label>
        <input type="text" id="uuid" placeholder="请输入UUID或Password">
      </div>

      <div class="form-group">
        <label>Path路径（可选）</label>
        <input type="text" id="customPath" placeholder="留空则使用默认路径 /" value="/">
        <small>自定义 Path 路径，例如：/v2ray 或 /。XHTTP 协议下 ?ed=2560 参数无效；该参数仅用于 WS Early Data。</small>
      </div>

      <div class="form-group">
        <label>自定义端口（可选）</label>
        <input type="text" id="customPorts" placeholder="例如：443,2053" oninput="syncOptionState()">
        <small>留空按来源端口生成；无来源端口时生成 443 和 80。开启仅 TLS 后过滤已知非 TLS 端口。</small>
      </div>

      <div class="section-title"><span>02</span>节点来源</div>
      <div class="list-item" onclick="toggleSwitch('switchDomain')">
        <div><div class="list-item-label">启用优选域名</div></div>
        <div class="switch active" id="switchDomain"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchIP')">
        <div><div class="list-item-label">启用优选IP</div></div>
        <div class="switch active" id="switchIP"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchGitHub')">
        <div><div class="list-item-label">启用GitHub优选</div></div>
        <div class="switch active" id="switchGitHub"></div>
      </div>

      <div class="form-group" id="githubUrlGroup" style="margin-top:12px;">
        <label>GitHub优选URL（可选）</label>
        <input type="text" id="githubUrl" placeholder="留空则使用默认地址" style="font-size:15px;">
        <small>自定义优选IP列表来源URL，留空则使用默认地址</small>
      </div>

      <div class="form-group" id="clashConfigModeGroup" style="margin-top:12px;">
        <label>分组与分流模板（Clash / sing-box）</label>
        <select id="clashConfigMode">
          <option value="default">默认配置</option>
          <option value="acl_default">内置：ACL4SSR 默认版</option>
          <option value="acl_nospeed">内置：ACL4SSR 无测速版</option>
          <option value="acl_mini">内置：ACL4SSR Mini</option>
          <option value="acl_Kisoul">内置：ACL4SSR Kisoul</option>
          <option value="custom">自定义远程配置文件</option>
        </select>
        <small>sing-box 原生读取所选模板；Clash 的远程模板交给订阅转换器。</small>
      </div>

      <div class="form-group" id="customClashConfigGroup" style="display:none; margin-top:12px;">
        <label>自定义远程配置文件地址</label>
        <input type="text" id="clashConfigUrl" placeholder="例如：https://example.com/ACL4SSR_Online.ini" style="font-size:15px;">
        <small>仅在选择“自定义远程配置文件”时生效</small>
      </div>

      <div class="form-group" style="margin-top:24px;">
        <div class="section-title"><span>03</span>节点协议</div>
        <div style="margin-top:8px;">
          <div class="list-item" onclick="toggleSwitch('switchVL')">
            <div><div class="list-item-label">VLESS (vl)</div></div>
            <div class="switch active" id="switchVL"></div>
          </div>
          <div class="list-item" onclick="toggleSwitch('switchTJ')">
            <div><div class="list-item-label">Trojan (tj)</div></div>
            <div class="switch" id="switchTJ"></div>
          </div>
          <div class="list-item" onclick="toggleSwitch('switchVM')">
            <div><div class="list-item-label">VMess (vm)</div></div>
            <div class="switch" id="switchVM"></div>
          </div>
        </div>
      </div>

      <div class="form-group" style="margin-top:24px;">
        <label>客户端选择</label>
        <select id="clientProfile" onchange="selectClientProfile()">
          <option value="sing-box">SING-BOX</option><option value="clash">CLASH</option><option value="stash">STASH</option>
          <option value="surge">SURGE</option><option value="loon">LOON</option><option value="quanx">QUANTUMULT X</option>
          <option value="v2ray">V2RAY</option><option value="v2rayng">V2RAYNG</option><option value="nekoray">NEKORAY</option><option value="shadowrocket">Shadowrocket</option>
        </select>
        <button type="button" class="generate-button" id="generateSubscription" onclick="generateSelectedClient()">生成 SING-BOX 订阅</button>
        <div class="context-note" id="clientScopeNote">点击客户端生成订阅。下方选项会显示该客户端的支持范围。</div>
        <div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:10px; margin-top:8px;">
          <button type="button" class="client-btn" onclick="generateClientLink('clash', 'CLASH')">CLASH</button>
          <button type="button" class="client-btn" onclick="generateClientLink('clash', 'STASH')">STASH</button>
          <button type="button" class="client-btn" onclick="generateClientLink('surge', 'SURGE')">SURGE</button>
          <button type="button" class="client-btn" onclick="generateClientLink('sing-box', 'SING-BOX')">SING-BOX</button>
          <button type="button" class="client-btn" onclick="generateClientLink('loon', 'LOON')">LOON</button>
          <button type="button" class="client-btn" onclick="generateClientLink('quanx', 'QUANTUMULT X')" style="font-size:13px;">QUANTUMULT X</button>
          <button type="button" class="client-btn" onclick="generateClientLink('v2ray', 'V2RAY')">V2RAY</button>
          <button type="button" class="client-btn" onclick="generateClientLink('v2ray', 'V2RAYNG')">V2RAYNG</button>
          <button type="button" class="client-btn" onclick="generateClientLink('v2ray', 'NEKORAY')">NEKORAY</button>
          <button type="button" class="client-btn" onclick="generateClientLink('v2ray', 'Shadowrocket')" style="font-size:13px;">Shadowrocket</button>
        </div>
        <div class="result-url" id="clientSubscriptionUrl"></div>
      <p style="font-size:12px;color:#86868b;">SING-BOX 使用原生 JSON（1.14），支持 UDP/XUDP/TFO/证书校验及上方选中的远程 INI 模板分组、分流。规则会写入配置；URL-REGEX 无法转换，Android 不支持按进程名分流。Emoji/Expand/New Name/FDN 仍用于其他客户端的订阅转换器。</p>
      </div>

      <div class="form-group">
        <div class="section-title"><span>04</span>动态优选筛选</div>
        <label>IP 版本（仅筛选动态优选来源）</label>
        <div style="display:flex; gap:16px; margin-top:8px; flex-wrap:wrap;">
          <label class="checkbox-label">
            <input type="checkbox" id="ipv4Enabled" checked>
            <span>IPv4</span>
          </label>
          <label class="checkbox-label">
            <input type="checkbox" id="ipv6Enabled" checked>
            <span>IPv6</span>
          </label>
        </div>
      </div>

      <div class="form-group">
        <label>运营商（仅筛选动态优选来源）</label>
        <div style="display:flex; gap:16px; flex-wrap:wrap; margin-top:8px;">
          <label class="checkbox-label">
            <input type="checkbox" id="ispMobile" checked>
            <span>移动</span>
          </label>
          <label class="checkbox-label">
            <input type="checkbox" id="ispUnicom" checked>
            <span>联通</span>
          </label>
          <label class="checkbox-label">
            <input type="checkbox" id="ispTelecom" checked>
            <span>电信</span>
          </label>
        </div>
      </div>

      <div class="section-title"><span>05</span>连接选项</div>
      <div class="list-item" onclick="toggleSwitch('switchTLS')" style="margin-top:8px;">
        <div>
          <div class="list-item-label">仅TLS节点</div>
          <div class="list-item-description">启用后只生成带TLS的节点，不生成非TLS节点（如80端口）</div>
        </div>
        <div class="switch" id="switchTLS"></div>
      </div>

      <div class="form-group">
        <label>动态优选 IP 来源</label>
        <select id="ipSource"><option value="uouin">api.uouin.com（默认）</option><option value="wetest">wetest（原来源）</option></select>
        <details class="advanced-field" id="customAPIField"><summary>自定义兼容 API 地址（可选）</summary><input type="text" id="dynamicIPUrl" placeholder="https://example.com/api"></details>
        <label class="checkbox-label fallback-option"><input type="checkbox" id="ipFallback" checked><span>新 API 失败时回退 wetest</span></label>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchXHTTP')">
        <div><div class="list-item-label">VLESS XHTTP（实验性）</div><div class="list-item-description">支持原始 V2RAY / V2RAYNG（Xray）、Shadowrocket（2.2.67+）及 CLASH（支持 XHTTP 的 Mihomo，含远程 INI 模板）、默认模板 STASH（iOS/tvOS 3.6+、macOS 4.3+）；旧版 Clash 不支持。请确认客户端内核及已部署的 XHTTP 服务端均支持。开启即确认两端支持。当前订阅生成器不实现 Workers XHTTP 转发；普通 WS Worker 不能直接使用。Clash 远程模板由 Worker 在转换后补回 XHTTP；Stash 远程模板、其他客户端及未确认路径回退 WS。Trojan / VMess 继续 WS，路径沿用上方自定义路径；Mihomo 输出会移除遗留的 WS ?ed=数字，其他查询参数请改为纯路径；Mihomo 模式 auto，padding 100-1000（订阅参数 xhttpMode / xhttpPaddingBytes 可调整）；其他客户端保持原模式。</div><div class="context-note" id="xhttpCompatibilityNote"></div></div>
        <div class="switch" id="switchXHTTP"></div>
      </div>
      <div class="form-group linked-panel" id="xhttpOptionsPanel" hidden>
        <label for="xhttpMode">Mihomo XHTTP 模式</label>
        <select id="xhttpMode">
          <option value="auto" selected>auto（自动，默认）</option>
          <option value="stream-one">stream-one</option>
          <option value="stream-up">stream-up</option>
          <option value="packet-up">packet-up</option>
        </select>
        <label for="xhttpPaddingBytes">Padding 字节范围</label>
        <input type="text" id="xhttpPaddingBytes" value="100-1000" placeholder="100-1000">
        <small>仅 Clash/Mihomo 生效，默认模板与远程 INI 均支持。模式需要服务端支持；路径沿用上方自定义路径。</small>
      </div>
      <div class="list-item" onclick="toggleSwitch('switchECH')">
        <div><div class="list-item-label">ECH（加密 ClientHello）</div><div class="list-item-description">默认关闭；开启后仅生成 TLS 节点，需要客户端和服务端支持</div></div>
        <div class="switch" id="switchECH"></div>
      </div>
      <div class="form-group">
        <label>ECH 查询域名（可选）</label>
        <input type="text" id="customECHDomain" placeholder="默认：cloudflare-ech.com">
        <label>ECH 查询 DNS（HTTPS DoH，可选）</label>
        <input type="text" id="customDNS" placeholder="默认：https://dns.alidns.com/dns-query">
        <small id="echDNSNote">可自定义 HTTPS DoH，留空使用 https://dns.alidns.com/dns-query；ECH 查询域名留空使用 cloudflare-ech.com。sing-box 与 Clash/Mihomo 应用查询 DNS；Stash 保留原逻辑，其他客户端取决于转换器及内核支持。</small>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchXUDP')">
        <div>
          <div class="list-item-label">XUDP（UDP流量的优化扩展技术）</div>
          <div class="list-item-description">启用后开启“UDP流量的优化扩展技术”</div>
        </div>
        <div class="switch active" id="switchXUDP"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchUDP')">
        <div>
          <div class="list-item-label">UDP（UDP流量转发）</div>
          <div class="list-item-description">启用后开启“UDP流量转发”功能</div>
        </div>
        <div class="switch active" id="switchUDP"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchTFO')">
        <div>
          <div class="list-item-label">TFO（TCP快速打开）</div>
          <div class="list-item-description">启用后开启“TCP快速打开”功能</div>
        </div>
        <div class="switch active" id="switchTFO"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchEmoji')">
        <div>
          <div class="list-item-label">Emoji（显示国家/地区或平台图标）</div>
          <div class="list-item-description">启用后开启“显示国家/地区或平台图标”功能</div>
        </div>
        <div class="switch active" id="switchEmoji"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchExpand')">
        <div>
          <div class="list-item-label">Expand（本地化远程规则）</div>
          <div class="list-item-description">启用后开启“将远程规则展开并写入本地配置文件”功能</div>
        </div>
        <div class="switch active" id="switchExpand"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchNewName')">
        <div>
          <div class="list-item-label">New Name（启用 Clash 新版本的字段格式）</div>
          <div class="list-item-description">启用后订阅转换链接使用 Clash 新版本的字段格式</div>
        </div>
        <div class="switch active" id="switchNewName"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchSCV')">
        <div>
          <div class="list-item-label">SCV（跳过证书验证）</div>
          <div class="list-item-description">启用后开启“跳过证书验证”功能</div>
        </div>
        <div class="switch active" id="switchSCV"></div>
      </div>

      <div class="list-item" onclick="toggleSwitch('switchFDN')">
        <div>
          <div class="list-item-label">FDN（过滤废弃/失效节点）</div>
          <div class="list-item-description">启用后开启“过滤废弃/失效节点”功能</div>
        </div>
        <div class="switch active" id="switchFDN"></div>
      </div>
    </div>

    <div class="footer">
      <p>简化版优选工具 • 默认配置走原生配置文件，内置/自定义走远程配置文件</p>
    </div>
  </div>

  <script>
    let switches = {
      switchDomain: true,
      switchIP: true,
      switchGitHub: true,
      switchVL: true,
      switchTJ: false,
      switchVM: false,
      switchTLS: false,
      switchECH: false,
      switchXHTTP: false,
      switchXUDP: true,
      switchUDP: true,
      switchTFO: true,
      switchEmoji: true,
      switchExpand: true,
      switchNewName: true,
      switchSCV: true,
      switchFDN: true
    };

    const SUB_CONVERTER_URL = "${realScu}";
    const PRESET_CONFIG_MAP = ${JSON.stringify(presetClashConfigMap)};

    let activeClient = '';
    let activeClientName = ''; 
    let tlsBeforeECH = false;
    const disabledSwitches = new Set();

    const clientProfiles = {
      'sing-box': ['sing-box', 'SING-BOX'], clash: ['clash', 'CLASH'], stash: ['clash', 'STASH'],
      surge: ['surge', 'SURGE'], loon: ['loon', 'LOON'], quanx: ['quanx', 'QUANTUMULT X'],
      v2ray: ['v2ray', 'V2RAY'], v2rayng: ['v2ray', 'V2RAYNG'], nekoray: ['v2ray', 'NEKORAY'], shadowrocket: ['v2ray', 'Shadowrocket']
    };
    function selectClientProfile() {
      const profile = clientProfiles[document.getElementById('clientProfile').value] || clientProfiles['sing-box'];
      activeClient = profile[0];
      activeClientName = profile[1];
      document.getElementById('generateSubscription').textContent = '生成 ' + profile[1] + ' 订阅';
      syncOptionState();
    }
    function generateSelectedClient() {
      const profile = clientProfiles[document.getElementById('clientProfile').value] || clientProfiles['sing-box'];
      generateClientLink(profile[0], profile[1]);
    }
    function arrangeSettings() {
      if (!document.querySelector) return;
      const card = document.querySelector('.card');
      document.querySelectorAll('.section-title').forEach(function (heading) { heading.remove(); });
      const field = function (id) { return document.getElementById(id).closest('.form-group'); };
      const row = function (id) { return document.getElementById(id).closest('.list-item'); };
      const connection = ['domain','uuid','customPath','customPorts'].map(field);
      const sources = ['switchDomain','switchIP','switchGitHub'].map(row);
      const dynamic = field('ipSource'), versions = field('ipv4Enabled'), carriers = field('ispMobile');
      const ech = field('customECHDomain');
      const protocol = field('switchVL');
      const client = field('clientProfile');
      document.querySelector('.client-btn').parentElement.hidden = true;
      const oldNote = client.querySelector('p'); if (oldNote) oldNote.remove();
      dynamic.classList.add('linked-panel'); dynamic.id = 'dynamicSourcePanel';
      dynamic.appendChild(versions); dynamic.appendChild(carriers);
      const sourceCaption = document.createElement('div'); sourceCaption.className = 'source-note';
      sourceCaption.textContent = '这些筛选仅影响动态优选 IP。原生地址、优选域名与自定义列表不受影响。';
      dynamic.appendChild(sourceCaption);
      ech.classList.add('linked-panel'); ech.id = 'echOptionsPanel';
      const echBadge = document.createElement('div'); echBadge.className = 'state-badge'; echBadge.id = 'echStateBadge'; row('switchECH').firstElementChild.appendChild(echBadge);
      const sourceBadge = document.createElement('div'); sourceBadge.className = 'state-badge'; sourceBadge.id = 'ipStateBadge'; row('switchIP').firstElementChild.appendChild(sourceBadge);
      const converter = document.createElement('details'); converter.className = 'converter-panel'; converter.id = 'converterOptionsPanel';
      converter.innerHTML = '<summary>订阅转换器选项</summary><p class="source-note">仅在使用订阅转换器时生效。</p>';
      ['switchEmoji','switchExpand','switchNewName','switchFDN'].forEach(function (id) { converter.appendChild(row(id)); });
      const sections = [
        ['连接信息','填写代理域名与身份信息，端口和路径可按需调整。',connection],
        ['节点来源','可组合多个来源；原生地址始终保留。',[sources[0],sources[1],dynamic,sources[2],field('githubUrl')]],
        ['协议与连接','选择至少一种协议，再配置加密与传输选项。',[protocol,row('switchXHTTP'),document.getElementById('xhttpOptionsPanel'),row('switchECH'),ech,row('switchTLS'),row('switchUDP'),row('switchXUDP'),row('switchTFO'),row('switchSCV')]],
        ['分组与分流','从远程模板读取策略；默认模式使用基础分组。',[field('clashConfigMode'),field('clashConfigUrl')]],
        ['生成订阅','先选客户端，选项会同步显示对应的支持范围。',[client,converter]]
      ];
      sections.forEach(function (definition) {
        const section = document.createElement('section'); section.className = 'settings-section';
        const title = document.createElement('h2'); title.textContent = definition[0]; section.appendChild(title);
        const caption = document.createElement('p'); caption.className = 'section-caption'; caption.textContent = definition[1]; section.appendChild(caption);
        definition[2].forEach(function (element) { element.style.marginTop = ''; section.appendChild(element); });
        card.appendChild(section);
      });
    }

    function syncOptionState() {
      if (!document.querySelectorAll) return;
      disabledSwitches.clear();
      const nativeClashOptions = activeClient === 'clash' && activeClientName === 'CLASH'
        && document.getElementById('clashConfigMode').value === 'default';
      if (nativeClashOptions) switches.switchXUDP = !!switches.switchUDP && !!switches.switchVL;
      const xhttpAllowed = switches.switchVL && ((activeClient === 'v2ray' && ['V2RAY','V2RAYNG','Shadowrocket'].includes(activeClientName))
        || (activeClient === 'clash' && (activeClientName === 'CLASH' || (activeClientName === 'STASH' && document.getElementById('clashConfigMode').value === 'default'))));
      if (!xhttpAllowed) switches.switchXHTTP = false;
      const mihomoXHTTP = switches.switchXHTTP && activeClient === 'clash' && activeClientName === 'CLASH';
      document.getElementById('xhttpOptionsPanel').hidden = !mihomoXHTTP;
      ['xhttpMode','xhttpPaddingBytes'].forEach(function (id) { document.getElementById(id).disabled = !mihomoXHTTP; });
      function availability(id, reason) {
        const element = document.getElementById(id);
        if (!element) return;
        const row = element.closest('.list-item');
        row.classList.toggle('is-disabled', !!reason);
        element.setAttribute('aria-disabled', reason ? 'true' : 'false');
        let note = row.querySelector('.option-reason');
        if (!note) { note = document.createElement('div'); note.className = 'option-reason'; row.firstElementChild.appendChild(note); }
        note.textContent = reason || '';
        note.hidden = !reason;
        if (reason) disabledSwitches.add(id);
      }
      Object.keys(switches).forEach(function (id) {
        const element = document.getElementById(id);
        element.classList.toggle('active', switches[id]);
        element.setAttribute('aria-checked', String(switches[id]));
        availability(id, '');
      });
      if (!xhttpAllowed) availability('switchXHTTP', '当前客户端或转换路径不支持本脚本的 XHTTP 输出，自动使用 WS');
      const xhttpNote = document.getElementById('xhttpCompatibilityNote');
      if (xhttpNote) xhttpNote.textContent = activeClient === 'sing-box' ? '官方 sing-box 未列出 XHTTP 传输；第三方分支不在本配置支持范围内。'
        : activeClientName === 'NEKORAY' ? '原版 NEKORAY 4.x 已移除 Xray；按其 sing-box 内核回退 WS。'
        : activeClient === 'surge' ? 'Surge 官方协议列表未列出 VLESS / XHTTP；回退 WS 不会使 VLESS 自动兼容 Surge。'
        : activeClient === 'loon' || activeClient === 'quanx' ? '未确认官方 XHTTP 支持，且当前走转换器；回退 WS。'
        : activeClient === 'clash' && activeClientName === 'CLASH' && document.getElementById('clashConfigMode').value !== 'default' ? 'Mihomo 支持 XHTTP；保留远程 INI 和转换参数，Worker 在转换器输出中补回 XHTTP。需可用 XHTTP 服务端与转发。'
        : activeClientName === 'STASH' && document.getElementById('clashConfigMode').value !== 'default' ? 'Stash 的远程模板保留原转换流程，此路径仍回退 WS。'
        : xhttpAllowed ? '请核对上方最低版本与实际内核；开启表示已确认两端支持。脚本无法自动检测客户端版本。' : '请先选择客户端并开启 VLESS。';
      const mode = document.getElementById('clashConfigMode').value;
      const converter = activeClient && activeClient !== 'sing-box' && activeClient !== 'v2ray'
        && (activeClient !== 'clash' || mode !== 'default');
      if (switches.switchECH) availability('switchTLS', 'ECH 已开启，必须保留 TLS');
      if (!switches.switchUDP || !switches.switchVL) availability('switchXUDP', '仅在 UDP 和 VLESS 都开启时生效');
      else if (nativeClashOptions) availability('switchXUDP', '当前 Mihomo VLESS 内核默认启用 XUDP，不能单独关闭；关闭 UDP 后不生效');
      if (activeClient && activeClient !== 'sing-box' && !nativeClashOptions && !converter) {
        ['switchUDP','switchXUDP','switchTFO','switchSCV'].forEach(function (id) {
          availability(id, '当前原生或原始订阅未应用此选项');
        });
      }
      if (activeClient && !converter) {
        ['switchEmoji','switchExpand','switchNewName','switchFDN'].forEach(function (id) {
          availability(id, activeClient === 'sing-box' && id === 'switchExpand'
            ? 'sing-box 模板规则始终内嵌' : '仅订阅转换器使用此选项');
        });
      }
      ['githubUrl'].forEach(function (id) { document.getElementById(id).disabled = !switches.switchGitHub; });
      const source = document.getElementById('ipSource');
      source.disabled = !switches.switchIP;
      document.getElementById('dynamicIPUrl').disabled = !switches.switchIP || source.value === 'wetest';
      document.getElementById('ipFallback').disabled = !switches.switchIP || source.value === 'wetest';
      ['ipv4Enabled','ipv6Enabled','ispMobile','ispUnicom','ispTelecom'].forEach(function (id) {
        document.getElementById(id).disabled = !switches.switchIP;
      });
      ['customECHDomain','customDNS'].forEach(function (id) { document.getElementById(id).disabled = !switches.switchECH; });
      document.getElementById('customDNS').placeholder = '默认：https://dns.alidns.com/dns-query';
      const dnsNote = document.getElementById('echDNSNote');
      if (dnsNote) dnsNote.textContent = activeClient === 'sing-box' ? '可自定义 HTTPS DoH，留空使用默认值；仅 ECH 域名的 HTTPS 记录查询使用它，其余 DNS 保持原设置。'
        : activeClient === 'clash' && activeClientName === 'CLASH' ? '可自定义 HTTPS DoH，留空使用 https://dns.alidns.com/dns-query；ECH 查询域名留空使用 cloudflare-ech.com。仅为 ECH 域名添加 DNS 策略（含节点解析策略），其余模板 DNS 保留；不兼容的 YAML 明确报错。'
        : activeClientName === 'STASH' ? 'Stash 保留原有 ECH 转换逻辑；此 DoH 值仅随原始节点参数传递，本脚本不改写 Stash DNS，是否采用取决于客户端与转换器。'
        : activeClient === 'v2ray' ? '可填写 HTTPS DoH；会写入原始节点 ech 参数，实际采用取决于客户端及内核，未进行导入实测。'
        : 'DoH 值仅随原始节点传给转换器，尚未确认当前客户端是否采用；不能保证转换后 ECH / DNS 生效。';
      document.getElementById('clashConfigMode').disabled = activeClient === 'v2ray';
      document.getElementById('clashConfigUrl').disabled = activeClient === 'v2ray';
      const echPanel = document.getElementById('echOptionsPanel'); if (echPanel) echPanel.hidden = !switches.switchECH;
      const dynamicPanel = document.getElementById('dynamicSourcePanel'); if (dynamicPanel) dynamicPanel.hidden = !switches.switchIP;
      const customAPI = document.getElementById('customAPIField'); if (customAPI) customAPI.hidden = !switches.switchIP || source.value === 'wetest';
      const fallbackRow = document.getElementById('ipFallback').closest('label'); if (fallbackRow) fallbackRow.hidden = source.value === 'wetest';
      const echBadge = document.getElementById('echStateBadge'); if (echBadge) echBadge.textContent = switches.switchECH ? '已联动 · 仅 TLS 节点' : '';
      const ipBadge = document.getElementById('ipStateBadge'); if (ipBadge) ipBadge.textContent = switches.switchIP ? source.value === 'wetest' ? '来源 · wetest' : '来源 · uouin API' : '';
      const ports = document.getElementById('customPorts').value.trim();
      const onlyHTTP = ports && ports.split(',').every(function (port) { return [80,8080,8880,2052,2082,2086,2095].includes(Number(port.trim())); });
      if (onlyHTTP && !switches.switchTLS && !switches.switchECH) availability('switchSCV', '当前端口仅生成非 TLS 节点，无证书校验');
      const converterPanel = document.getElementById('converterOptionsPanel'); if (converterPanel) converterPanel.hidden = !converter;
      document.getElementById('clientScopeNote').textContent = !activeClient ? '点击客户端生成订阅。下方选项会显示该客户端的支持范围。'
        : activeClient === 'sing-box' ? 'sing-box：原生 JSON，支持分组模板和连接选项；转换器专属选项不生效。'
        : activeClient === 'v2ray' ? '原始节点订阅：不应用分组模板及转换器选项。'
        : converter ? '当前使用订阅转换器；选项是否生效取决于转换器与客户端支持。' : nativeClashOptions ? 'Clash/Mihomo 原生配置：UDP、TFO、SCV 已应用到节点；VLESS 的 XUDP 由内核默认启用。转换器专属选项不生效。' : '当前使用原生基础配置；转换器专属选项不生效。';
      document.querySelectorAll('.client-btn').forEach(function (button) {
        button.classList.toggle('selected', !!activeClient && button.getAttribute('onclick').includes("'" + activeClient + "'"));
      });
    }

    function invalidateSubscriptionLink() {
      const result = document.getElementById('clientSubscriptionUrl');
      if (!result || !result.textContent) return;
      result.textContent = '设置已修改，请重新生成订阅，并在客户端替换旧订阅地址；刷新旧地址不会应用页面上的新设置。';
      result.style.display = 'block';
      result.setAttribute('aria-live', 'polite');
    }

    function toggleSwitch(id) {
      if (disabledSwitches.has(id)) return;
      if (['switchVL','switchTJ','switchVM'].includes(id) && switches[id]
        && ['switchVL','switchTJ','switchVM'].filter(function (key) { return switches[key]; }).length === 1) {
        alert('请至少保留一个节点协议'); return;
      }
      switches[id] = !switches[id];
      if (id === 'switchECH') {
        if (switches.switchECH) { tlsBeforeECH = switches.switchTLS; switches.switchTLS = true; }
        else switches.switchTLS = tlsBeforeECH;
      }
      if (!switches.switchUDP || !switches.switchVL) switches.switchXUDP = false;
      syncOptionState();
      invalidateSubscriptionLink();
    }

    function toggleClashConfigInput() {
      const mode = document.getElementById('clashConfigMode').value;
      const customGroup = document.getElementById('customClashConfigGroup');
      customGroup.style.display = mode === 'custom' ? 'block' : 'none';
      syncOptionState();
    }

    function tryOpenApp(schemeUrl, fallbackCallback, timeout) {
      timeout = timeout || 2500;
      let appOpened = false;
      let callbackExecuted = false;
      const startTime = Date.now();

      const blurHandler = function () {
        const elapsed = Date.now() - startTime;
        if (elapsed < 3000 && !callbackExecuted) appOpened = true;
      };

      const hiddenHandler = function () {
        const elapsed = Date.now() - startTime;
        if (elapsed < 3000 && !callbackExecuted) appOpened = true;
      };

      window.addEventListener('blur', blurHandler);
      document.addEventListener('visibilitychange', hiddenHandler);

      const iframe = document.createElement('iframe');
      iframe.style.display = 'none';
      iframe.src = schemeUrl;
      document.body.appendChild(iframe);

      setTimeout(function () {
        if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
        window.removeEventListener('blur', blurHandler);
        document.removeEventListener('visibilitychange', hiddenHandler);

        if (!callbackExecuted) {
          callbackExecuted = true;
          if (!appOpened && fallbackCallback) fallbackCallback();
        }
      }, timeout);
    }

    function generateClientLink(clientType, clientName) {
      activeClient = clientType;
      activeClientName = clientName;
      syncOptionState();
      const domain = document.getElementById('domain').value.trim();
      const uuid = document.getElementById('uuid').value.trim();
      const customPath = (document.getElementById('customPath').value || '').trim() || '/';
      const customPortsRaw = ((document.getElementById('customPorts') || {}).value || '').trim();
      if (customPortsRaw && customPortsRaw.split(',').some(function (port) { return !/^\\d+$/.test(port.trim()) || Number(port.trim()) < 1 || Number(port.trim()) > 65535; })) {
        alert('端口需为 1–65535 的整数，多个端口用英文逗号分隔'); return;
      }
      if ((switches.switchECH || switches.switchTLS) && customPortsRaw && customPortsRaw.split(',').every(function (port) { return [80,8080,8880,2052,2082,2086,2095].includes(Number(port.trim())); })) {
        alert('ECH / 仅 TLS 已开启，请保留至少一个 TLS 端口，例如 443'); return;
      }
      const githubUrl = document.getElementById('githubUrl').value.trim();
      const clashConfigMode = (document.getElementById('clashConfigMode') || {}).value || 'default';
      const clashConfigUrlInput = ((document.getElementById('clashConfigUrl') || {}).value || '').trim();

      if (!domain || !uuid) {
        alert('请先填写域名和UUID/Password');
        return;
      }

      if (!switches.switchVL && !switches.switchTJ && !switches.switchVM) {
        alert('请至少选择一个协议（VLESS、Trojan或VMess）');
        return;
      }

      const ipv4Enabled = document.getElementById('ipv4Enabled').checked;
      const ipv6Enabled = document.getElementById('ipv6Enabled').checked;
      const ispMobile = document.getElementById('ispMobile').checked;
      const ispUnicom = document.getElementById('ispUnicom').checked;
      const ispTelecom = document.getElementById('ispTelecom').checked;
      const xudpEnabled = switches.switchXUDP;
      const udpEnabled = switches.switchUDP;
      const tfoEnabled = switches.switchTFO;
      const emojiEnabled = switches.switchEmoji;
      const expandEnabled = switches.switchExpand;
      const newNameEnabled = switches.switchNewName;
      const scvEnabled = switches.switchSCV;
      const fdnEnabled = switches.switchFDN;

      const currentUrl = new URL(window.location.href);
      const baseUrl = currentUrl.origin;

      let subscriptionUrl = baseUrl + '/' + uuid + '/sub?domain=' + encodeURIComponent(domain)
        + '&epd=' + (switches.switchDomain ? 'yes' : 'no')
        + '&epi=' + (switches.switchIP ? 'yes' : 'no')
        + '&egi=' + (switches.switchGitHub ? 'yes' : 'no');

      if (githubUrl) subscriptionUrl += '&piu=' + encodeURIComponent(githubUrl);
      subscriptionUrl += '&ev=' + (switches.switchVL ? 'yes' : 'no');
      if (switches.switchTJ) subscriptionUrl += '&et=yes';
      if (switches.switchVM) subscriptionUrl += '&mess=yes';
      if (!ipv4Enabled) subscriptionUrl += '&ipv4=no';
      if (!ipv6Enabled) subscriptionUrl += '&ipv6=no';
      if (!ispMobile) subscriptionUrl += '&ispMobile=no';
      if (!ispUnicom) subscriptionUrl += '&ispUnicom=no';
      if (!ispTelecom) subscriptionUrl += '&ispTelecom=no';
      if (switches.switchTLS) subscriptionUrl += '&dkby=yes';
      const ipSource = ((document.getElementById('ipSource') || {}).value || 'uouin');
      if (ipSource !== 'uouin') subscriptionUrl += '&ipSource=' + encodeURIComponent(ipSource);
      const dynamicIPUrl = (((document.getElementById('dynamicIPUrl') || {}).value || '')).trim();
      if (dynamicIPUrl) subscriptionUrl += '&dynamicIPUrl=' + encodeURIComponent(dynamicIPUrl);
      const ipFallback = document.getElementById('ipFallback');
      if (ipFallback && !ipFallback.checked) subscriptionUrl += '&ipFallback=no';
      if (switches.switchECH) {
        subscriptionUrl += '&ech=yes';
        const echDomain = (((document.getElementById('customECHDomain') || {}).value || '')).trim();
        const echDNS = (((document.getElementById('customDNS') || {}).value || '')).trim();
        if (echDomain) subscriptionUrl += '&customECHDomain=' + encodeURIComponent(echDomain);
        if (echDNS) subscriptionUrl += '&customDNS=' + encodeURIComponent(echDNS);
      }
      if (switches.switchXHTTP) subscriptionUrl += '&transport=xhttp&xhttpReady=yes&client=' + (clientType === 'clash' ? (clientName === 'STASH' ? 'stash' : 'mihomo') : clientName === 'Shadowrocket' ? 'shadowrocket' : clientName === 'V2RAYNG' ? 'v2rayng' : 'v2ray');
      else if (clientType === 'clash') subscriptionUrl += '&transport=ws';
      if (switches.switchXHTTP && clientType === 'clash' && clientName !== 'STASH') {
        const xhttpMode = document.getElementById('xhttpMode').value || 'auto';
        const padding = document.getElementById('xhttpPaddingBytes').value.trim() || '100-1000';
        const range = padding.split('-');
        if (!['auto','stream-one','stream-up','packet-up'].includes(xhttpMode) || range.length !== 2 || range.some(function (n) { return !/^[0-9]+$/.test(n) || !Number.isSafeInteger(Number(n)); }) || Number(range[0]) > Number(range[1]) || Number(range[1]) > 1000000) {
          alert('请检查 XHTTP 模式与 Padding 范围，例如 100-1000'); return;
        }
        subscriptionUrl += '&xhttpMode=' + encodeURIComponent(xhttpMode) + '&xhttpPaddingBytes=' + encodeURIComponent(padding);
      }
      if (customPath && customPath !== '/') subscriptionUrl += '&path=' + encodeURIComponent(customPath);
      if (customPortsRaw) subscriptionUrl += '&ports=' + encodeURIComponent(customPortsRaw);

      let finalClashConfigUrl = '';
      if (clashConfigMode === 'custom') {
        finalClashConfigUrl = clashConfigUrlInput;
      } else if (PRESET_CONFIG_MAP[clashConfigMode]) {
        finalClashConfigUrl = PRESET_CONFIG_MAP[clashConfigMode];
      }

      let finalUrl = subscriptionUrl;
      let schemeUrl = '';
      let displayName = clientName || '';
      const urlElement = document.getElementById('clientSubscriptionUrl');

      // V2Ray类客户端直接使用原始订阅
      if (clientType === 'v2ray') {
        urlElement.textContent = finalUrl;
        urlElement.style.display = 'block';

        if (clientName === 'V2RAY') {
          navigator.clipboard.writeText(finalUrl).then(function () {
            alert(displayName + ' 订阅链接已复制');
          });
        } else if (clientName === 'Shadowrocket') {
          schemeUrl = 'shadowrocket://add/' + encodeURIComponent(finalUrl);
          tryOpenApp(schemeUrl, function () {
            navigator.clipboard.writeText(finalUrl).then(function () {
              alert(displayName + ' 订阅链接已复制');
            });
          });
        } else if (clientName === 'V2RAYNG') {
          schemeUrl = 'v2rayng://install?url=' + encodeURIComponent(finalUrl);
          tryOpenApp(schemeUrl, function () {
            navigator.clipboard.writeText(finalUrl).then(function () {
              alert(displayName + ' 订阅链接已复制');
            });
          });
        } else if (clientName === 'NEKORAY') {
          schemeUrl = 'nekoray://install-config?url=' + encodeURIComponent(finalUrl);
          tryOpenApp(schemeUrl, function () {
            navigator.clipboard.writeText(finalUrl).then(function () {
              alert(displayName + ' 订阅链接已复制');
            });
          });
        }
        return;
      }

      // Clash / Stash 特殊逻辑
      if (clientType === 'clash') {
        if (!finalClashConfigUrl) {
          finalUrl = subscriptionUrl + '&target=clash';
          if (clientName === 'STASH' && !switches.switchXHTTP) finalUrl += '&client=stash';
          if (clientName !== 'STASH') finalUrl += '&udp=' + udpEnabled + '&xudp=' + xudpEnabled + '&tfo=' + tfoEnabled + '&scv=' + scvEnabled;
        } else {
          const encodedUrl = encodeURIComponent(subscriptionUrl);
          finalUrl = SUB_CONVERTER_URL
            + '?target=clash'
            + '&url=' + encodedUrl
            + '&config=' + encodeURIComponent(finalClashConfigUrl)
            + '&insert=false'
            + '&emoji=' + (emojiEnabled ? 'true' : 'false')
            + '&list=false'
            + '&xudp=' + (xudpEnabled ? 'true' : 'false')
            + '&udp=' + (udpEnabled ? 'true' : 'false')
            + '&tfo=' + (tfoEnabled ? 'true' : 'false')
            + '&expand=' + (expandEnabled ? 'true' : 'false')
            + '&scv=' + (scvEnabled ? 'true' : 'false')
            + '&fdn=' + (fdnEnabled ? 'true' : 'false')
            + '&new_name=' + (newNameEnabled ? 'true' : 'false');
        }

        if (finalClashConfigUrl && clientName !== 'STASH') {
          const converterLink = new URL(finalUrl);
          const defaults = {insert:'false',emoji:'true',list:'false',xudp:'true',udp:'true',tfo:'true',expand:'true',scv:'false',fdn:'true',new_name:'true'};
          const overrides = new URLSearchParams();
          Object.keys(defaults).forEach(function (key) {
            const value = converterLink.searchParams.get(key);
            if (value !== null && value !== defaults[key]) overrides.set(key,value);
          });
          const preset = Object.keys(PRESET_CONFIG_MAP).find(function (key) { return PRESET_CONFIG_MAP[key] === finalClashConfigUrl; });
          finalUrl = subscriptionUrl + '&target=' + (switches.switchXHTTP ? 'clash-compat' : switches.switchECH ? 'clash-ech' : 'clash-template')
            + '&template=' + encodeURIComponent(preset || finalClashConfigUrl)
            + (overrides.size ? '&cv=' + encodeURIComponent(overrides.toString()) : '');
        }
        urlElement.textContent = finalUrl;
        urlElement.style.display = 'block';

        if (clientName === 'STASH') {
          schemeUrl = 'stash://install?url=' + encodeURIComponent(finalUrl);
          displayName = 'STASH';
        } else {
          schemeUrl = 'clash://install-config?url=' + encodeURIComponent(finalUrl);
          displayName = 'CLASH';
        }

        tryOpenApp(schemeUrl, function () {
          navigator.clipboard.writeText(finalUrl).then(function () {
            alert(displayName + ' 订阅链接已复制');
          });
        });
        return;
      }

      // sing-box 原生输出；不改变其他客户端的订阅转换器及远程模板流程。
      if (clientType === 'sing-box') {
        if (clashConfigMode === 'custom' && !finalClashConfigUrl) {
          alert('请填写自定义远程配置文件地址');
          return;
        }
        finalUrl = subscriptionUrl + '&target=sing-box'
          + '&xudp=' + xudpEnabled
          + '&udp=' + udpEnabled
          + '&tfo=' + tfoEnabled
          + '&scv=' + scvEnabled;
        if (finalClashConfigUrl) finalUrl += '&config=' + encodeURIComponent(finalClashConfigUrl);
        urlElement.textContent = finalUrl;
        urlElement.style.display = 'block';
        schemeUrl = 'sing-box://install-config?url=' + encodeURIComponent(finalUrl);
        tryOpenApp(schemeUrl, function () {
          navigator.clipboard.writeText(finalUrl).then(function () {
            alert('SING-BOX 订阅链接已复制');
          });
        });
        return;
      }

      // 其他客户端仍走订阅转换器
      const encodedUrl = encodeURIComponent(subscriptionUrl);
      finalUrl = SUB_CONVERTER_URL
        + '?target=' + clientType
        + '&url=' + encodedUrl
        + '&insert=false'
        + '&emoji=' + (emojiEnabled ? 'true' : 'false')
        + '&list=false'
        + '&xudp=' + (xudpEnabled ? 'true' : 'false')
        + '&udp=' + (udpEnabled ? 'true' : 'false')
        + '&tfo=' + (tfoEnabled ? 'true' : 'false')
        + '&expand=' + (expandEnabled ? 'true' : 'false')
        + '&scv=' + (scvEnabled ? 'true' : 'false')
        + '&fdn=' + (fdnEnabled ? 'true' : 'false')
        + '&new_name=' + (newNameEnabled ? 'true' : 'false');

      urlElement.textContent = finalUrl;
      urlElement.style.display = 'block';

      if (clientType === 'surge') {
        schemeUrl = 'surge:///install-config?url=' + encodeURIComponent(finalUrl);
        displayName = 'SURGE';
      } else if (clientType === 'sing-box') {
        schemeUrl = 'sing-box://install-config?url=' + encodeURIComponent(finalUrl);
        displayName = 'SING-BOX';
      } else if (clientType === 'loon') {
        schemeUrl = 'loon://install?url=' + encodeURIComponent(finalUrl);
        displayName = 'LOON';
      } else if (clientType === 'quanx') {
        schemeUrl = 'quantumult-x://install-config?url=' + encodeURIComponent(finalUrl);
        displayName = 'QUANTUMULT X';
      }

      if (schemeUrl) {
        tryOpenApp(schemeUrl, function () {
          navigator.clipboard.writeText(finalUrl).then(function () {
            alert(displayName + ' 订阅链接已复制');
          });
        });
      } else {
        navigator.clipboard.writeText(finalUrl).then(function () {
          alert(displayName + ' 订阅链接已复制');
        });
      }
    }

    document.addEventListener('DOMContentLoaded', function () {
      arrangeSettings();
      const modeSelect = document.getElementById('clashConfigMode');
      if (modeSelect) {
        modeSelect.addEventListener('change', toggleClashConfigInput);
        toggleClashConfigInput();
      }
      document.getElementById('ipSource').addEventListener('change', syncOptionState);
      document.querySelectorAll('.switch').forEach(function (element) {
        element.setAttribute('role', 'switch');
        element.setAttribute('aria-label', element.closest('.list-item').querySelector('.list-item-label')?.textContent || element.id);
        element.setAttribute('tabindex', '0');
        element.addEventListener('keydown', function (event) {
          if (event.key === ' ' || event.key === 'Enter') { event.preventDefault(); toggleSwitch(element.id); }
        });
      });
      selectClientProfile();
      document.addEventListener('input', invalidateSubscriptionLink);
      document.addEventListener('change', invalidateSubscriptionLink);
    });
  </script>
</body>
</html>`;
}




// Set Mihomo's main resolvers and scope any ECH resolver policy to the ECH query name.
function applyMihomoDNS(text, ech) {
  const nameservers = '["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]';
  const lines = text.split(/\r?\n/);
  const top = lines.map((line, index) => /^dns\s*:/.test(line) ? index : -1).filter(index => index >= 0);
  if (top.length > 1) throw new Error('重复的 dns 配置');
  if (!top.length) {
    text += '\ndns:\n  enable: true\n  default-nameserver: [223.5.5.5, 119.29.29.29]\n  nameserver: ' + nameservers + '\n';
    return ech ? applyMihomoDNS(text, ech) : text;
  }
  const begin = top[0];
  if (!/^dns:\s*(?:#.*)?$/.test(lines[begin])) throw new Error('Mihomo DNS 需要块格式 dns');
  function dnsEnd() {
    let end = begin + 1;
    while (end < lines.length && !/^[^\s#]/.test(lines[end])) end++;
    return end;
  }
  function child(key) {
    const found = [];
    for (let i = begin + 1; i < dnsEnd(); i++) if (lines[i].startsWith('  ' + key + ':')) found.push(i);
    if (found.length > 1) throw new Error('重复的 DNS 字段: ' + key);
    return found.length ? found[0] : -1;
  }
  // A conservative editor: unknown indentation, merges or aliases fail explicitly.
  for (let i = begin + 1; i < dnsEnd(); i++) {
    if (/^\s*(?:#.*)?$/.test(lines[i])) continue;
    if (/^\s*<<:/.test(lines[i]) || /\t/.test(lines[i]) || /^ [^ ]/.test(lines[i])) throw new Error('DNS 缩进或合并结构不受支持');
  }
  function insertDefault(key, value) {
    if (child(key) < 0) lines.splice(begin + 1, 0, '  ' + key + ': ' + value);
  }
  const main = child('nameserver');
  if (main < 0) insertDefault('nameserver', nameservers);
  else {
    let end = main + 1;
    while (end < dnsEnd() && !/^  [^\s#-]/.test(lines[end])) end++;
    const comments = lines.slice(main + 1, end).filter(line => /^\s*(?:#.*)?$/.test(line));
    lines.splice(main, end - main, '  nameserver: ' + nameservers, ...comments);
  }

  if (!ech) return lines.join('\n');
  const enabled = child('enable');
  if (enabled < 0) lines.splice(begin + 1, 0, '  enable: true');
  else if (!/^  enable:\s*true\s*(?:#.*)?$/.test(lines[enabled])) throw new Error('模板 DNS 未开启，请在模板中启用后使用自定义 ECH DNS');
  insertDefault('default-nameserver', '[223.5.5.5, 119.29.29.29]');
  // Mihomo requires a non-empty resolver list when a proxy DNS policy is set.
  const proxyResolver = child('proxy-server-nameserver');
  if (proxyResolver < 0) insertDefault('proxy-server-nameserver', nameservers);
  else {
    const match = lines[proxyResolver].match(/^  proxy-server-nameserver:[ \t]*(\[[ \t]*\]|null|~)?[ \t]*(#.*)?$/i);
    if (match) {
      let firstValue = proxyResolver + 1;
      while (firstValue < dnsEnd() && /^\s*(?:#.*)?$/.test(lines[firstValue])) firstValue++;
      const hasBlockList = /^ {2,}-\s+/.test(lines[firstValue] || '');
      if (match[1] || !hasBlockList) {
        lines[proxyResolver] = '  proxy-server-nameserver: ' + nameservers + (match[2] ? ' ' + match[2] : '');
      }
    }
  }
  for (const key of ['nameserver-policy', 'proxy-server-nameserver-policy']) {
    let i = child(key);
    if (i < 0) { lines.splice(begin + 1, 0, '  ' + key + ':'); i = begin + 1; }
    if (!new RegExp('^  ' + key + ':\\s*(?:#.*)?$').test(lines[i])) throw new Error('自定义 ECH DNS 需要块格式 ' + key);
    let end = i + 1;
    while (end < dnsEnd() && !/^  [^\s#-]/.test(lines[end])) end++;
    for (let j = i + 1; j < end; j++) {
      if (/^\s*(?:#.*)?$/.test(lines[j])) continue;
      if (/^    [^\s#-]/.test(lines[j])) {
        const m = lines[j].match(/^    ("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^:]+):/);
        if (!m) throw new Error('DNS 策略键格式不受支持');
        let domain = m[1].trim();
        if (domain.startsWith('"')) domain = JSON.parse(domain);
        else if (domain.startsWith("'")) domain = domain.slice(1, -1).replace(/''/g, "'");
        if (domain.toLowerCase() === ech.domain.toLowerCase()) {
          let next = j + 1;
          while (next < end && !/^    [^\s#-]/.test(lines[next])) next++;
          lines.splice(j, next - j); end -= next - j; j--;
        }
      }
    }
    lines.splice(i + 1, 0, '    ' + JSON.stringify(ech.domain) + ': [' + JSON.stringify(ech.dns) + ']');
  }
  return lines.join('\n');
}

// Patch only generated TLS proxy entries, retaining template groups, rules and DNS.
// Unsupported YAML is rejected explicitly rather than returning an unverified ECH subscription.

// A bounded editor for the common block/flow proxy lists emitted by subconverter.
// Other YAML structures are rejected instead of returning a WS subscription as XHTTP.
function splitClashFlowMap(raw) {
  raw = raw.trim();
  if (!raw.startsWith('{') || !raw.endsWith('}')) throw new Error('不支持的 flow 节点');
  const parts = []; let quote = '', depth = 0, start = 1;
  for (let i = 1; i < raw.length - 1; i++) {
    const ch = raw[i];
    if (quote) {
      if (quote === '"' && ch === '\\') { i++; continue; }
      if (ch === quote) { if (quote === "'" && raw[i + 1] === "'") i++; else quote = ''; }
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '#') throw new Error('不支持 flow 节点内注释');
    if (ch === '{' || ch === '[') depth++;
    if (ch === '}' || ch === ']') depth--;
    if (depth < 0) throw new Error('flow 节点括号无效');
    if (ch === ',' && depth === 0) { parts.push(raw.slice(start, i)); start = i + 1; }
  }
  if (quote || depth) throw new Error('flow 节点未闭合');
  parts.push(raw.slice(start, -1));
  const keys = new Set();
  return parts.filter(part => part.trim()).map(part => {
    const m = part.trim().match(/^([a-zA-Z0-9_-]+)\s*:\s*([\s\S]*)$/);
    if (!m || keys.has(m[1])) throw new Error('不支持的或重复的 flow 字段');
    keys.add(m[1]); return { key: m[1], value: m[2] };
  });
}
function clashScalar(value) {
  value = value.trim();
  if (value.startsWith('"')) return JSON.parse(value);
  if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1).replace(/''/g, "'");
  if (/[\n\r]/.test(value) || /^[&*!>|{[]/.test(value)) throw new Error('不支持的节点标量');
  return value.replace(/\s+#.*$/, '').trim();
}
function rewriteClashProxyList(text, transform) {
  const lines = text.split(/\r?\n/);
  const begin = lines.findIndex(line => /^proxies:\s*(?:#.*)?$/.test(line));
  if (begin < 0) throw new Error('远程 YAML 必须包含块格式 proxies 列表');
  let end = begin + 1;
  while (end < lines.length && !/^[a-zA-Z_][^:]*:/.test(lines[end])) end++;
  const starts = [];
  for (let i = begin + 1; i < end; i++) {
    const m = lines[i].match(/^( *)-\s+/);
    if (m && (!starts.length || m[1].length === starts[0].indent)) starts.push({ index: i, indent: m[1].length });
  }
  if (!starts.length) throw new Error('远程结果没有代理节点');
  const output = []; let changed = 0;
  output.push(...lines.slice(0, starts[0].index));
  for (let n = 0; n < starts.length; n++) {
    const { index, indent } = starts[n];
    const next = n + 1 < starts.length ? starts[n + 1].index : end;
    const original = lines.slice(index, next);
    const content = original[0].replace(/^ *-\s+/, '');
    const flow = content.startsWith('{');
    let fields;
    if (flow) {
      fields = splitClashFlowMap([content, ...original.slice(1)].join('\n').trim());
    } else {
      fields = []; const seen = new Set();
      const body = [' '.repeat(indent + 2) + content, ...original.slice(1)];
      const prefix = ' '.repeat(indent + 2);
      for (const line of body) {
        if (line.startsWith(prefix) && line[prefix.length] !== ' ') {
          const m = line.slice(prefix.length).match(/^([a-zA-Z0-9_-]+):(?:\s+(.*)|\s*)$/);
          if (m) {
            if (seen.has(m[1])) throw new Error('重复节点字段: ' + m[1]);
            seen.add(m[1]); fields.push({ key: m[1], value: m[2] || '', raw: [line] }); continue;
          }
        }
        if (!fields.length) throw new Error('不支持的块格式节点');
        fields[fields.length - 1].raw.push(line);
      }
    }
    const get = key => { const field = fields.find(field => field.key === key); return field ? clashScalar(field.value) : ''; };
    const updates = transform(get, fields);
    if (!updates) { output.push(...original); continue; }
    changed++;
    const removed = new Set(Object.keys(updates));
    fields = fields.filter(field => !removed.has(field.key));
    for (const [key, value] of Object.entries(updates)) if (value !== null) fields.push({ key, value });
    if (flow) {
      output.push(' '.repeat(indent) + '- {' + fields.map(field => field.key + ': ' + field.value).join(', ') + '}');
    } else {
      const rewritten = [];
      for (const field of fields) rewritten.push(...(field.raw || [' '.repeat(indent + 2) + field.key + ': ' + field.value]));
      if (!rewritten.length) throw new Error('节点为空');
      rewritten[0] = ' '.repeat(indent) + '- ' + rewritten[0].slice(indent + 2);
      output.push(...rewritten);
    }
  }
  if (!changed) throw new Error('未找到可进行兼容处理的节点');
  output.push(...lines.slice(end)); return output.join('\n');
}
function isGeneratedClashProxy(get, options) {
  const credential = get(get('type') === 'trojan' ? 'password' : 'uuid');
  return credential.toLowerCase() === options.uuid.toLowerCase()
    && get('servername').toLowerCase() === options.host.toLowerCase();
}
// Rename only generated XHTTP node labels and their explicit proxy-group references.
function renameClashGroupReferences(text, renamed) {
  if (!renamed.size) return text;
  const lines = text.split(/\r?\n/);
  const begin = lines.findIndex(line => /^proxy-groups:\s*(?:#.*)?$/.test(line));
  if (begin < 0) return text;
  let end = begin + 1;
  while (end < lines.length && !/^[^\s#][^:]*:/.test(lines[end])) end++;

  // Inline lists (including flow-style groups): proxies: [nodeA, "nodeB"].
  for (let i = begin + 1; i < end; i++) {
    let line = lines[i], searchAt = 0;
    while (true) {
      const match = /(?:^|[\s,{])proxies:\s*\[/.exec(line.slice(searchAt));
      if (!match) break;
      const opening = searchAt + match.index + match[0].lastIndexOf('[');
      let closing = -1, quote = '';
      for (let pos = opening + 1; pos < line.length; pos++) {
        const c = line[pos];
        if (quote) {
          if (quote === '"' && c === '\\') { pos++; continue; }
          if (c === quote) { if (quote === "'" && line[pos + 1] === "'") pos++; else quote = ''; }
        } else if (c === '"' || c === "'") quote = c;
        else if (c === ']') { closing = pos; break; }
      }
      if (closing < 0) throw new Error('不支持跨行的 proxy-groups proxies 列表，拒绝更改节点名称');
      const items = [], raw = line.slice(opening + 1, closing);
      let partStart = 0, inQuote = '';
      for (let j = 0; j <= raw.length; j++) {
        const c = raw[j];
        if (j === raw.length || (c === ',' && !inQuote)) {
          const item = raw.slice(partStart, j);
          const old = clashScalar(item);
          items.push(renamed.has(old) ? JSON.stringify(renamed.get(old)) : item);
          partStart = j + 1;
        } else if (inQuote) {
          if (inQuote === '"' && c === '\\') j++;
          else if (c === inQuote) { if (inQuote === "'" && raw[j + 1] === "'") j++; else inQuote = ''; }
        } else if (c === '"' || c === "'") inQuote = c;
      }
      const updated = '[' + items.join(',') + ']';
      line = line.slice(0, opening) + updated + line.slice(closing + 1);
      searchAt = opening + updated.length;
    }
    lines[i] = line;
  }

  // Indented lists: proxies:\n  - nodeA\n  - nodeB.
  for (let i = begin + 1; i < end; i++) {
    const m = lines[i].match(/^(\s*)proxies:\s*(?:#.*)?$/);
    if (!m) continue;
    const indent = m[1].length;
    for (let j = i + 1; j < end; j++) {
      if (/^\s*(?:#.*)?$/.test(lines[j])) continue;
      const n = lines[j].match(/^(\s*)-\s+(.+)$/);
      if (!n || n[1].length <= indent) break;
      const old = clashScalar(n[2]);
      if (renamed.has(old)) lines[j] = n[1] + '- ' + JSON.stringify(renamed.get(old));
    }
  }
  return lines.join('\n');
}

function restoreRemoteClashXHTTP(text, options) {
  if (!options.host) throw new Error('缺少 XHTTP Host');
  const renamed = new Map(), existing = new Set();
  const result = rewriteClashProxyList(text, get => {
    const originalName = get('name');
    if (originalName) existing.add(originalName);
    if (get('type') !== 'vless' || !isGeneratedClashProxy(get, options)) return null;
    if (get('network') !== 'ws') throw new Error('转换后的生成节点不是 WS，无法安全补回 XHTTP');
    const updates = { network: 'xhttp', 'ws-opts': null, 'ws-headers': null,
      'xhttp-opts': '{path: ' + JSON.stringify(normalizeMihomoXHTTPPath(options.path)) + ', host: ' + JSON.stringify(options.host) + ', mode: ' + options.mode + ', x-padding-bytes: ' + JSON.stringify(options.padding) + '}' };
    // Preserve suffixes added by converters, for example " 4" or " (2)".
    const expected = /-\d+-(?:WS|XHTTP)(?:-TLS)?(?=(?:\s+(?:\(\d+\)|\d+))?$)/i;
    if (originalName && expected.test(originalName)) {
      const newName = originalName.replace(expected,
        '-' + get('port') + '-XHTTP' + (get('tls') === 'true' ? '-TLS' : ''));
      if (newName !== originalName) {
        renamed.set(originalName, newName);
        updates.name = JSON.stringify(newName);
      }
    }
    return updates;
  });
  for (const [oldName, newName] of renamed) {
    if (existing.has(newName) && oldName !== newName) throw new Error('XHTTP 更名后与已有节点重名: ' + newName);
  }
  return renameClashGroupReferences(result, renamed);
}
function restoreRemoteClashECH(text, ech, options) {
  return rewriteClashProxyList(text, (get, fields) => {
    if (!['vless', 'trojan', 'vmess'].includes(get('type')) || get('tls') !== 'true' || !isGeneratedClashProxy(get, options)) return null;
    if (fields.some(field => field.key === 'ech-opts')) throw new Error('远程节点已含 ECH，拒绝覆盖未知结构');
    return { 'ech-opts': '{enable: true, query-server-name: ' + JSON.stringify(ech.domain) + '}' };
  });
}

// 主处理函数
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (env && env.scu) {
      scu = env.scu;
    }

    if (path === '/' || path === '') {
      return new Response(generateHomePage(scu), {
        headers: { 'Content-Type': 'text/html; charset=utf-8' }
      });
    }

    if (path === '/test-optimize-api') {
      if (request.method === 'OPTIONS') {
        return new Response(null, {
          headers: {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type'
          }
        });
      }

      const apiUrl = url.searchParams.get('url');
      const port = url.searchParams.get('port') || '443';
      const timeout = parseInt(url.searchParams.get('timeout') || '3000', 10);

      if (!apiUrl) {
        return new Response(JSON.stringify({ success: false, error: '缺少url参数' }), {
          status: 400,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Access-Control-Allow-Origin': '*'
          }
        });
      }

      try {
        const results = await 请求优选API([apiUrl], port, timeout);
        return new Response(JSON.stringify({
          success: true,
          results: results,
          total: results.length,
          message: '成功获取 ' + results.length + ' 个优选IP'
        }, null, 2), {
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Access-Control-Allow-Origin': '*'
          }
        });
      } catch (error) {
        return new Response(JSON.stringify({ success: false, error: error.message }), {
          status: 500,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Access-Control-Allow-Origin': '*'
          }
        });
      }
    }

    // Apply the Mihomo DNS settings after the converter applies the remote template.
    const target = url.searchParams.get('target');
    if (['clash-template', 'clash-ech', 'clash-compat'].includes(target) && /^\/[^/]+\/sub$/.test(path)) {
      try {
        const ech = getECHOptions(url.searchParams);
        const xhttp = url.searchParams.get('transport') === 'xhttp' && url.searchParams.get('xhttpReady') === 'yes' && url.searchParams.get('client') === 'mihomo';
        if (target !== 'clash-template' && !ech && !xhttp) throw new Error('缺少 ECH 或已确认的 Mihomo XHTTP 设置');
        const query = new URLSearchParams(url.searchParams.get('converterQuery') || '');
        if (!url.searchParams.has('converterQuery')) {
          const template = url.searchParams.get('template');
          const config = presetClashConfigMap[template] || template;
          const configURL = new URL(config);
          if (!['https:', 'http:'].includes(configURL.protocol)) throw new Error('无效的模板 URL');
          const sourceURL = new URL(url);
          ['target','template','cv','converterQuery'].forEach(key => sourceURL.searchParams.delete(key));
          query.set('target','clash'); query.set('url',sourceURL.toString()); query.set('config',configURL.toString());
          const defaults = {insert:'false',emoji:'true',list:'false',xudp:'true',udp:'true',tfo:'true',expand:'true',scv:'false',fdn:'true',new_name:'true'};
          const overrides = new URLSearchParams(url.searchParams.get('cv') || '');
          if (target === 'clash-template') {
            for (const key of Object.keys(defaults)) {
              if (!overrides.has(key) && url.searchParams.has(key)) overrides.set(key, url.searchParams.get(key));
              sourceURL.searchParams.delete(key);
            }
            query.set('url', sourceURL.toString());
          }
          for (const [key,value] of overrides) {
            if (!Object.hasOwn(defaults,key) || !['true','false'].includes(value)) throw new Error('无效的转换选项');
            defaults[key] = value;
          }
          for (const [key,value] of Object.entries(defaults)) query.set(key,value);
        }
        const source = new URL(query.get('url'));
        if (query.get('target') !== 'clash' || source.origin !== url.origin || source.pathname !== path
          || source.searchParams.has('target')) throw new Error('转换器来源无效');
        // Sanitize at the request boundary, including saved converterQuery URLs.
        // The outer URL retains the user's ECH settings for restoration.
        if (source.searchParams.get('domain') !== url.searchParams.get('domain') || (source.searchParams.get('path') || '/') !== (url.searchParams.get('path') || '/')) throw new Error('兼容来源参数不一致');
        const options = { uuid: decodeURIComponent(path.split('/')[1]), host: url.searchParams.get('domain'), path: url.searchParams.get('path') || '/' };
        if (!options.host || !isValidUUID(options.uuid)) throw new Error('无效的兼容节点身份');
        if (xhttp) {
          Object.assign(options, getMihomoXHTTPOptions(url.searchParams));
          normalizeMihomoXHTTPPath(options.path);
          source.searchParams.delete('transport');
          source.searchParams.delete('xhttpReady');
        }
        if (ech) {
          source.searchParams.delete('ech');
          source.searchParams.delete('customECHDomain');
          source.searchParams.delete('customDNS');
          // Removing ECH must retain the TLS-only node selection it implied.
          source.searchParams.set('dkby', 'yes');
        }
        query.set('url', source.toString());
        const converter = new URL(scu);
        converter.search = query.toString();
        const result = await fetch(converter, { signal: AbortSignal.timeout(15000) });
        if (!result.ok) throw new Error('转换器 HTTP ' + result.status);
        let text = await result.text();
        if (xhttp) {
          text = restoreRemoteClashXHTTP(text, options);
        }
        if (ech) text = restoreRemoteClashECH(text, ech, options);
        text = applyMihomoDNS(text, ech);
        return new Response(text, { headers: { 'Content-Type': 'text/yaml; charset=utf-8' } });
      } catch (error) { return new Response('Clash 兼容处理失败: ' + error.message, { status: 422 }); }
    }
    const pathMatch = path.match(/^\/([^\/]+)\/sub$/);
    if (pathMatch) {
      const uuid = pathMatch[1];
      const domain = url.searchParams.get('domain');

      if (!domain) {
        return new Response('缺少域名参数', { status: 400 });
      }

      epd = url.searchParams.get('epd') !== 'no';
      epi = url.searchParams.get('epi') !== 'no';
      egi = url.searchParams.get('egi') !== 'no';
      const piu = url.searchParams.get('piu') || defaultIPURL;

      const evEnabled = url.searchParams.get('ev') === 'yes' || (url.searchParams.get('ev') === null && ev);
      const etEnabled = url.searchParams.get('et') === 'yes';
      const vmEnabled = url.searchParams.get('mess') === 'yes';

      const ipv4Enabled = url.searchParams.get('ipv4') !== 'no';
      const ipv6Enabled = url.searchParams.get('ipv6') !== 'no';

      const ispMobile = url.searchParams.get('ispMobile') !== 'no';
      const ispUnicom = url.searchParams.get('ispUnicom') !== 'no';
      const ispTelecom = url.searchParams.get('ispTelecom') !== 'no';

      const disableNonTLS = url.searchParams.get('dkby') === 'yes';
      const customPath = url.searchParams.get('path') || '/';

      const portsParam = url.searchParams.get('ports') || '';
      const customPorts = portsParam
        .split(',')
        .map(s => parseInt((s || '').trim(), 10))
        .filter(n => Number.isFinite(n) && n > 0 && n < 65536);

      return await handleSubscriptionRequest(
        request,
        uuid,
        domain,
        piu,
        ipv4Enabled,
        ipv6Enabled,
        ispMobile,
        ispUnicom,
        ispTelecom,
        evEnabled,
        etEnabled,
        vmEnabled,
        disableNonTLS,
        customPath,
        customPorts
      );
    }

    return new Response('Not Found', { status: 404 });
  }
};



