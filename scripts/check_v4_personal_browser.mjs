import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {checkProductLogins} from './check_v4_product_login.mjs';
import {checkBranding} from './check_v4_branding.mjs';
import {checkApplicationCredentials} from './check_v4_application_credentials.mjs';

import {checkProfiles, openManagementPage} from './check_v4_oidc_profiles.mjs';

const fixture = JSON.parse(readFileSync(0, 'utf8'));
const {chromium} = await import(pathToFileURL(process.argv[2]).href);
const browser = await chromium.launch({channel: 'chromium', headless: true,
  args:['--ignore-certificate-errors-spki-list=' + fixture.product_key_pin]});
const password = 'V4-' + randomBytes(20).toString('hex');
const errors = [];
const checks = [];
const statuses = [];
let stage = 'registration';
const button = (p, name) => p.getByRole('button', { name: new RegExp('^' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/([\u3400-\u9fff])(?=[\u3400-\u9fff])/g, '$1\\s*') + '$') });

async function selectPolicy(page, name, option) {
  const field = page.getByRole('combobox', {name, exact: true});
  await field.scrollIntoViewIfNeeded();
  await field.press('ArrowDown');
  await page.getByRole('option', {name: option, exact: true}).click();
}
async function setRegistrationOpen(page, open) {
  const toggle = page.getByRole('switch', {name: '开放此租户注册'});
  if ((await toggle.getAttribute('aria-checked')) !== String(open)) await toggle.click();
}
async function newPage() {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', () => errors.push(stage));
  page.on('response', async r => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/auth/personal/') && r.status() >= 400) {
      const body = await r.json().catch(() => ({}));
      const key = body.error?.code ?? body.error ?? body.code;
      statuses.push({path:path.split('/').slice(0,4).join('/'), status:r.status(),
        code:typeof key === 'string' && /^[a-z_]{1,50}$/.test(key) ? key : undefined});
    }
  });
  return page;
}
async function mail(email, pattern) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const result = await (await fetch(fixture.inbox + '/api/v1/messages')).json();
    for (const item of result.messages) {
      if (!item.To.some(t => t.Address === email)) continue;
      const message = await (await fetch(fixture.inbox + '/api/v1/message/' + item.ID)).json();
      if (pattern.test(message.Text)) return message.Text;
    }
    await new Promise(resolve => setTimeout(resolve, 300));
  }
  throw Error('verification email was not delivered');
}
async function registerAndLogin(page, email, displayName) {
  await page.goto(fixture.personal);
  await button(page, '注册账号').click();
  await page.getByLabel('邮箱', {exact:true}).fill(email);
  if (displayName) await page.getByLabel('显示名称（选填）').fill(displayName);
  await page.getByLabel('密码', {exact:true}).fill(password);
  await button(page, '注册并验证邮箱').click();
  await page.getByRole('heading', {name:'查看验证邮件'}).waitFor();
  const message = await mail(email, /#verify=/);
  const id = message.match(/#verify=([0-9a-f-]{36})/)[1];
  const code = message.match(/验证码：([0-9]{6})/)[1];
  await page.goto(fixture.personal + '#verify=' + id);
  await page.getByLabel('邮箱', {exact:true}).fill(email);
  await page.getByLabel('邮件验证码').fill(code);
  await button(page, '验证邮箱').click();
  await page.getByRole('heading', {name:'登录个人账号'}).waitFor();
  await page.getByLabel('密码', {exact:true}).fill(password);
  await button(page, '登录').click();
  await page.getByText('暂无可在账号中心查看的租户。').waitFor();
  const account = button(page, displayName ?? email.split('@')[0]);
  await account.press('ArrowDown');
  await page.getByText(email, {exact:true}).waitFor();
  await page.getByRole('menuitem', { name: '退出登录' }).press('Escape');
  assert.ok(await account.evaluate(el => document.activeElement === el));
  await page.reload();
  await account.waitFor();
  const cookies = await page.context().cookies();
  assert.ok(cookies.some(c => c.name === 'idp_v4_personal' && c.httpOnly && c.path === '/auth/personal'));
}
async function checkProductMemberPortal(reportsOwner, fixedEmail) {
  const tab = await newPage();
  const api = path => new URL('/auth/personal/' + path, fixture.personal).href;
  const headers = {Origin:new URL(fixture.personal).origin, 'X-Embedded-Idp-Browser':'1'};
  async function listTenants() {
    const response = await tab.request.get(api('tenants'));
    assert.equal(response.status(),200);
    return (await response.json()).tenants.map(row => row.tenant_id).sort();
  }
  async function toggleAccess() {
    await reportsOwner.getByRole('switch', {name:'允许普通成员在账号中心查看本租户'}).click();
    const response = reportsOwner.waitForResponse(r => r.request().method() === 'PATCH' && r.url().endsWith('/registration'));
    await button(reportsOwner, '保存注册规则').click();
    const saved = await response;
    assert.equal(saved.status(), 200);
    assert.deepEqual(Object.keys(saved.request().postDataJSON()).sort(), ['expected_version','member_self_service']);
  }
  await tab.goto(fixture.personal + '#create');
  await tab.getByLabel('邮箱', {exact:true}).fill(fixedEmail);
  await tab.getByLabel('密码', {exact:true}).fill(password);
  await button(tab, '登录').click();
  await tab.getByRole('heading', {name:'创建租户'}).waitFor();
  const original = await (await tab.request.get(api('me'))).json();
  assert.equal(original.email, fixedEmail);
  assert.deepEqual(await listTenants(), []);
  const duplicate = await tab.request.post(api('registrations'), {headers, data:{email:fixedEmail,password}});
  assert.equal(duplicate.status(),202);
  await tab.getByLabel('租户名称').fill('我的独立团队');
  await button(tab,'确认创建').click();
  await tab.getByText('已创建租户。你是这个租户的所有者。').waitFor();
  const owned = await listTenants();
  assert.equal(owned.length,1);
  assert.notEqual(owned[0],'reports');
  assert.equal((await (await tab.request.get(api('me'))).json()).account_id, original.account_id);
  const admin = await newPage();
  await admin.goto(fixture.management);
  await admin.getByLabel('邮箱', {exact:true}).fill(fixedEmail);
  await admin.getByLabel('密码', {exact:true}).fill(password);
  await button(admin,'登录').click();
  const enter = button(admin,'进入 我的独立团队');
  await Promise.race([enter.waitFor(), admin.locator('.management-shell').waitFor()]);
  if (await enter.isVisible()) await enter.click();
  await admin.locator('.management-shell').waitFor();

  await toggleAccess();
  assert.deepEqual(await listTenants(), ['reports',owned[0]].sort());
  await tab.reload();
  await button(tab,'退出 示例报告团队').click();
  await admin.goto(fixture.management + '#/tenants/reports/members');
  await admin.getByRole('heading', {name:'无权访问',exact:true}).waitFor();
  await toggleAccess();
  await button(tab,'退出此租户').click();
  await tab.getByText('此租户已无法在账号中心访问，列表已更新。').waitFor();
  assert.deepEqual(await listTenants(), owned);
  for (const id of ['reports','no-such-team']) {
    assert.equal((await tab.request.put(api('tenant-membership/username'), {headers, data:{tenant_id:id,username:'new-alias'}})).status(),404);
    assert.equal((await tab.request.post(api('tenants/' + id + '/leave'), {headers, data:{}})).status(),404);
  }
  await tab.route("**/auth/personal/tenants*", async route => {
    if (route.request().method() !== "GET") return route.continue();
    const url = new URL(route.request().url());
    url.searchParams.set("limit", "1");
    await route.continue({url:url.href});
  });
  await toggleAccess();
  await tab.reload();
  await button(tab, '下一页').click();
  await tab.getByText('示例报告团队',{exact:true}).waitFor();
  await toggleAccess();
  await button(tab, '上一页').click();
  await tab.getByText('我的独立团队',{exact:true}).waitFor();
  assert.equal(await tab.getByText('示例报告团队',{exact:true}).count(),0);
  assert.equal(await button(tab, '下一页').count(),0);
  assert.equal((await tab.request.get(api('me'))).status(),200);
  await admin.goto(fixture.management + '#/tenants/' + owned[0] + '/governance');
  await admin.locator('.tenant-owner-summary').getByText('所有者',{exact:true}).waitFor();
}

async function checkAccountsAndGovernance() {
  if (fixture.legacy_owner) {
    stage = 'legacy_owner_reverification_and_claim';
    const legacy = await newPage();
    const legacyPassword = readFileSync(fixture.password_file, 'utf8');
    await legacy.goto(fixture.personal);
    await legacy.getByLabel('邮箱', {exact:true}).fill(fixture.legacy_owner);
    await legacy.getByLabel('密码', {exact:true}).fill(legacyPassword);
    const verificationRequired = legacy.waitForResponse(response =>
      new URL(response.url()).pathname.endsWith('/auth/personal/login'));
    await button(legacy, '登录').click();
    const loginResponse = await verificationRequired;
    assert.equal(loginResponse.status(), 202);
    assert.deepEqual(await loginResponse.json(), {status:'verification_required'});
    await legacy.getByRole('heading', {name:'补验个人邮箱'}).waitFor();
    const message = await mail(fixture.legacy_owner, /#reverify=/);
    const id = message.match(/#reverify=([0-9a-f-]{36})/)[1];
    const code = message.match(/验证码：([0-9]{6})/)[1];
    await legacy.goto(fixture.personal + '#reverify=' + id);
    await legacy.getByLabel('邮箱', {exact:true}).fill(fixture.legacy_owner);
    await legacy.getByLabel('邮件验证码').fill(code);
    await button(legacy, '验证邮箱').click();
    await legacy.getByRole('heading', {name:'登录个人账号'}).waitFor();
    await legacy.getByLabel('密码', {exact:true}).fill(legacyPassword);
    const authenticated = legacy.waitForResponse(response =>
      new URL(response.url()).pathname.endsWith('/auth/personal/login'));
    await button(legacy, '登录').click();
    assert.equal((await authenticated).status(), 200);
    assert.ok((await legacy.context().cookies()).some(c => c.name === 'idp_v4_personal' && c.httpOnly));
    const personalTenants = await legacy.request.get(new URL('/auth/personal/tenants', fixture.personal).href);
    assert.equal(personalTenants.status(), 200);
    assert.deepEqual((await personalTenants.json()).tenants.map(t => t.tenant_id).sort(),
      ['legacy-claim', 'reports']);

    const legacyManagement = await newPage();
    await legacyManagement.goto(fixture.management);
    await legacyManagement.getByLabel('邮箱', {exact:true}).fill(fixture.legacy_owner);
    await legacyManagement.getByLabel('密码', {exact:true}).fill(legacyPassword);
    await button(legacyManagement, '登录').click();
    const legacyChoice = button(legacyManagement, '进入 待指定所有者示例团队');
    await legacyChoice.waitFor();
    await button(legacyManagement, '进入 示例报告团队').waitFor();
    assert.equal(await button(legacyManagement, '进入 仅普通成员示例团队').count(), 0);
    checks.push('personal_and_management_tenant_scopes');
    await legacyChoice.click();
    await legacyManagement.locator('.management-shell').waitFor();
    await legacyManagement.evaluate(() => {location.hash = '#/tenants/legacy-claim/governance';});
    await legacyManagement.getByText('尚未指定', {exact:true}).waitFor();
    await button(legacyManagement, '指定首任所有者').click();
    await button(legacyManagement.getByRole('row').filter({hasText:fixture.legacy_owner}), '选择此成员').click();
    await button(legacyManagement, '核对并继续').click();
    await button(legacyManagement.getByRole('dialog'), '指定首任所有者').click();
    await legacyManagement.locator('.tenant-owner-summary').getByText('所有者', {exact:true}).waitFor();
    checks.push('legacy_owner_reverification_and_claim');
  }
  const owner = await newPage();
  const ownerEmail = 'owner@example.test';
  await registerAndLogin(owner, ownerEmail, '报告负责人');
  checks.push('verified_personal_account_without_membership');
  stage = 'create_tenant';
  await button(owner, '创建租户').click();
  await owner.getByLabel('租户名称').fill('报告团队');
  await button(owner, '确认创建').click();
  await owner.getByText('已创建租户。你是这个租户的所有者。').waitFor();
  const list = await (await owner.request.get(new URL('/auth/personal/tenants', fixture.personal).href)).json();
  assert.equal(list.tenants.length, 1);
  const tenantId = list.tenants[0].tenant_id;
  checks.push('create_tenant_as_unique_owner');
  stage = 'owner_leave_protected';
  assert.equal(await button(owner, '退出 报告团队').count(), 0);
  const deny = await owner.request.post(new URL('/auth/personal/tenants/' + tenantId + '/leave',fixture.personal).href,
    {headers:{Origin:new URL(fixture.personal).origin},data:{}});
  assert.ok([403,409].includes(deny.status()));
  checks.push(stage);
  stage = 'tenant_management_login';
  const management = await newPage();
  await management.goto(fixture.management);
  await management.getByLabel('邮箱', {exact:true}).fill(ownerEmail);
  await management.getByLabel('密码', {exact:true}).fill(password);
  await button(management, '登录').click();
  // This account has just one manageable tenant. Both supported login outcomes
  // must resolve to the same server-selected tenant before reading its summary.
  const enter = button(management, '进入 报告团队');
  await Promise.race([enter.waitFor(), management.locator('.management-shell').waitFor()]);
  if (await enter.isVisible()) await enter.click();
  await management.locator('.management-shell').waitFor();
  await management.evaluate(id => {location.hash = '#/tenants/' + encodeURIComponent(id) + '/governance';}, tenantId);
  await management.locator('.tenant-owner-summary').getByText('所有者', {exact:true}).waitFor();
  checks.push(stage);
  stage = 'configure_registration';
  const desktopViewport = management.viewportSize();
  await management.setViewportSize({width:320, height:844});
  const registrationSwitch = management.getByRole('switch', {name:'开放此租户注册'});
  const track = await registrationSwitch.boundingBox();
  assert.ok(track && track.width > track.height * 1.5, 'compact switch keeps its track proportions');
  await setRegistrationOpen(management, true);
  await management.getByRole('switch', {name:'允许普通成员在账号中心查看本租户'}).click();
  await management.getByLabel('专属邀请链接').check();
  await selectPolicy(management, '邮箱验证', '加入时重新验证邮箱');
  await selectPolicy(management, '租户用户名', '加入时必填');
  await management.setViewportSize(desktopViewport);
  await button(management, '添加邮箱域').click();
  await management.getByRole('textbox', {name:'邮箱域 1', exact:true}).fill('example.test');
  await button(management, '保存注册规则').click();
  await management.getByText('注册规则已保存。', {exact:true}).waitFor();
  await button(management, '生成新邀请').click();
  await button(management.getByRole('dialog'), '生成邀请').click();
  const invitation = await management.getByLabel('租户邀请', {exact:true}).inputValue();
  assert.ok(invitation.length >= 43);
  await button(management, '我已保存，隐藏邀请').click();
  checks.push(stage);
  stage = 'join_with_verified_email_and_required_alias';
  const member = await newPage();
  const memberEmail = 'member@example.test';
  await registerAndLogin(member, memberEmail);
  async function joinWithAlias(alias, fresh) {
    await button(member, '使用邀请链接加入').click();
    await member.getByLabel('租户邀请链接').fill(invitation);
    await button(member, '查看邀请').click();
    await member.getByRole('heading', {name:'加入 报告团队'}).waitFor();
    if (fresh) {
      await button(member, '发送验证码').click();
      const message = await mail(memberEmail, /验证码：[0-9]{6}。/);
      const code = message.match(/验证码：([0-9]{6})。/)[1];
      await member.getByLabel('邮箱验证码').fill(code);
      await button(member, '验证邮箱').click();
    }
    await member.getByLabel('租户用户名', {exact:false}).fill(alias);
    await button(member, '确认加入').click();
    await member.getByText('已加入租户。', {exact:true}).waitFor();
  }
  await joinWithAlias('report-member',true);
  checks.push(stage);
  stage = 'leave_and_rejoin_without_old_privileges';
  await button(member, '退出 报告团队').click();
  await button(member, '退出此租户').click();
  await member.getByText('暂无可在账号中心查看的租户。').waitFor();
  await selectPolicy(management, '邮箱验证', '使用已验证的账号邮箱');
  const saved = management.waitForResponse(r => r.request().method() === 'PATCH' && r.url().endsWith('/registration'));
  await button(management, '保存注册规则').click();
  assert.equal((await saved).status(),200);
  await joinWithAlias('report-member',false);
  checks.push(stage);
  stage = 'hosted_product_login';
  await checkProductLogins(fixture,await newPage(),value => checks.push(value));
  stage = 'freeze_and_unfreeze_preserve_revocation';
  const platformPage = await newPage();
  await platformPage.goto(fixture.platform);
  await platformPage.getByLabel('邮箱', {exact:true}).fill(fixture.account);
  await platformPage.getByLabel('密码', {exact:true}).fill(readFileSync(fixture.password_file,'utf8'));
  await button(platformPage,'登录').click();
  await platformPage.locator('.management-shell').waitFor();
  await platformPage.goto(fixture.platform + '#/platform/accounts');
  await platformPage.getByLabel('邮箱',{exact:true}).fill(memberEmail);
  await button(platformPage,'查询').click();
  await button(platformPage,'管理账号安全 ' + memberEmail).click();
  await platformPage.getByText(/^认证正常 · 版本/).waitFor();
  async function setFreeze(frozen) {
    const action = frozen ? '冻结认证' : '解冻认证';
    await button(platformPage,action).click();
    const dialog = platformPage.getByRole('dialog',{name:action,exact:true});
    await dialog.getByLabel('操作原因').fill('本地验收');
    if (!frozen) await dialog.getByLabel('已确认账号凭据安全').check();
    await button(dialog,action).click();
    await platformPage.getByText(frozen ? /^认证已冻结 · 版本/ : /^认证正常 · 版本/).waitFor();
    const me = await member.request.get(new URL('/auth/personal/me',fixture.personal).href);
    assert.equal(me.status(),401);
  }
  await setFreeze(true);
  await setFreeze(false);
  checks.push(stage);
  stage = 'personal_recovery_after_leaving_last_tenant';
  await member.goto(fixture.personal);
  await member.getByLabel('邮箱',{exact:true}).fill(memberEmail);
  await member.getByLabel('密码',{exact:true}).fill(password);
  await button(member,'登录').click();
  await button(member,'退出 报告团队').click();
  await button(member,'退出此租户').click();
  await member.getByText('暂无可在账号中心查看的租户。').waitFor();
  const recovery = await newPage();
  await recovery.goto(fixture.personal);
  await button(recovery,'忘记密码').click();
  await recovery.getByRole('textbox',{name:'邮箱',exact:true}).fill(memberEmail);
  await button(recovery,'发送验证码').click();
  const recoveryMessage = await mail(memberEmail,/password recovery code is: [0-9]{6}/);
  await recovery.getByLabel('邮箱验证码').fill(recoveryMessage.match(/password recovery code is: ([0-9]{6})/)[1]);
  const replacement = 'V4-' + randomBytes(20).toString('hex');
  await recovery.getByLabel('设置新密码').fill(replacement);
  await recovery.getByLabel('确认新密码').fill(replacement);
  await button(recovery,'完成密码恢复').click();
  await recovery.getByText('操作已完成。请重新登录。',{exact:true}).waitFor();
  assert.equal((await member.request.get(new URL('/auth/personal/me',fixture.personal).href)).status(),401);
  await recovery.goto(fixture.personal);
  await recovery.getByLabel('邮箱',{exact:true}).fill(memberEmail);
  await recovery.getByLabel('密码',{exact:true}).fill(replacement);
  await button(recovery,'登录').click();
  await recovery.getByText('暂无可在账号中心查看的租户。').waitFor();
  checks.push(stage);
  stage = 'oidc_profile_admin';
  checks.push(...await checkProfiles(fixture,browser));
  stage = 'fixed_entry_registration';
  const reportsOwner = await newPage();
  await openManagementPage(fixture,reportsOwner,false,'governance');
  const signup = await newPage();
  await signup.goto(fixture.product + '/signup/start');
  assert.equal(new URL(signup.url()).origin,new URL(fixture.platform).origin);
  await signup.getByText('此入口暂未开放注册。').waitFor();
  await setRegistrationOpen(reportsOwner, true);
  await reportsOwner.getByLabel('专属邀请链接').check();
  await reportsOwner.getByLabel('固定产品入口 · report-spa').check();
  await selectPolicy(reportsOwner, '租户用户名', '加入时必填');
  await button(reportsOwner,'保存注册规则').click();
  await reportsOwner.getByText('注册规则已保存。',{exact:true}).waitFor();
  await signup.reload();
  const fixedEmail = 'fixed-signup@example.test';
  await signup.getByLabel('邮箱',{exact:true}).fill(fixedEmail);
  await signup.getByLabel('租户用户名（必填）').fill('sample-reader');
  await signup.getByLabel('密码',{exact:true}).fill(password);
  await button(signup,'注册并发送验证码').click();
  await signup.getByRole('heading',{name:'验证注册邮箱'}).waitFor();
  const verification = await mail(fixedEmail,/\b[0-9]{6}\b/);
  await signup.getByLabel('邮件验证码').fill(verification.match(/\b[0-9]{6}\b/)[0]);
  await button(signup,'验证邮箱').click();
  await signup.getByRole('heading',{name:'邮箱验证完成'}).waitFor();
  await signup.getByRole('link',{name:'返回产品登录'}).click();
  await signup.waitForURL(fixture.product + '/spa');
  await button(signup,'前往身份服务登录').waitFor();
  const phone = await browser.newContext({viewport:{width:390,height:844},isMobile:true,hasTouch:true});
  try {
    const mobile = await phone.newPage();
    mobile.setDefaultTimeout(10000);
    await mobile.goto(fixture.product + '/spa');
    await button(mobile,'前往身份服务登录').click();
    await mobile.getByLabel('邮箱或租户用户名').fill('sample-reader');
    await mobile.getByLabel('密码',{exact:true}).fill(password);
    assert.ok(await mobile.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
    await button(mobile,'登录').click();
    await mobile.getByText('已登录报告产品。当前租户为 reports。').waitFor();
    checks.push('mobile_web_login_with_tenant_username');
  } finally {await phone.close();}
  await button(reportsOwner,'生成新邀请').click();
  await button(reportsOwner.getByRole('dialog'),'生成邀请').click();
  const reportInvite = await reportsOwner.getByLabel('租户邀请',{exact:true}).inputValue();
  stage = 'product_member_portal_opt_in';
  await checkProductMemberPortal(reportsOwner, fixedEmail);
  checks.push(stage);
  stage = 'fixed_entry_registration';
  await button(owner,'使用邀请链接加入').click();
  await owner.getByLabel('租户邀请链接').fill(reportInvite);
  await button(owner,'查看邀请').click();
  await owner.getByRole('heading',{name:'加入 示例报告团队'}).waitFor();
  await owner.getByLabel('租户用户名').fill('visiting-owner');
  await button(owner,'确认加入').click();
  await owner.getByText('已加入租户。',{exact:true}).waitFor();
  const ownMemberships = await (await owner.request.get(new URL('/auth/personal/tenants',fixture.personal).href)).json();
  assert.deepEqual(ownMemberships.tenants.map(t=>t.tenant_id), [tenantId]);
  assert.ok(!ownMemberships.tenants.find(t=>t.tenant_id===tenantId).can_leave);
  checks.push('owner_joins_another_tenant_as_ordinary_member');
  await setRegistrationOpen(reportsOwner, false);
  const closed = reportsOwner.waitForResponse(r=>r.request().method()==='PATCH' && r.url().endsWith('/registration'));
  await button(reportsOwner,'保存注册规则').click();
  assert.equal((await closed).status(),200);
  await signup.goto(fixture.product + '/signup/start');
  await signup.getByText('此入口暂未开放注册。').waitFor();
  checks.push(stage);
  stage = 'transfer_and_archive_as_new_owner';
  await button(reportsOwner,'转移所有权').click();
  await button(reportsOwner.getByRole('row').filter({hasText:fixedEmail}),'选择此成员').click();
  await button(reportsOwner,'核对并继续').click();
  const transfer = reportsOwner.waitForResponse(r => r.request().method() === 'POST' && r.url().endsWith('/transfer-owner'));
  await button(reportsOwner.getByRole('dialog',{name:'确认转移所有权'}),'转移所有权').click();
  assert.equal((await transfer).status(),200);
  await reportsOwner.getByText('当前账号的租户管理权限已变更，请重新登录。').waitFor();
  const successor = await newPage();
  await successor.goto(fixture.management);
  await successor.getByLabel('邮箱',{exact:true}).fill(fixedEmail);
  await successor.getByLabel('密码',{exact:true}).fill(password);
  await button(successor,'登录').click();
  const selected = button(successor,'进入 示例报告团队');
  await Promise.race([selected.waitFor(),successor.locator('.management-shell').waitFor()]);
  if (await selected.isVisible()) await selected.click();
  await successor.locator('.management-shell').waitFor();
  await successor.goto(fixture.management + '#/tenants/reports/governance');
  await successor.locator('.tenant-owner-summary').getByText('所有者', {exact:true}).waitFor();
  await button(successor,'归档租户').click();
  await successor.getByLabel('操作原因').fill('验收报告团队归档');
  await button(successor,'核对并继续').click();
  const archive = successor.waitForResponse(r => r.request().method() === 'POST' && r.url().endsWith('/archive'));
  await button(successor.getByRole('dialog',{name:'确认归档租户'}),'归档租户').click();
  assert.equal((await archive).status(),200);
  await successor.getByText('当前账号的租户管理权限已变更，请重新登录。').waitFor();
  await owner.reload();
  await button(owner,'使用邀请链接加入').waitFor();
  const afterArchive = await (await owner.request.get(new URL('/auth/personal/tenants',fixture.personal).href)).json();
  assert.deepEqual(afterArchive.tenants.map(t=>t.tenant_id),[tenantId]);
  checks.push(stage);
  stage = 'platform_restores_archived_owner_and_preserves_audit';
  const recoveryPage = await newPage();
  await openManagementPage(fixture, recoveryPage, true, 'governance');
  await button(recoveryPage, '恢复租户所有权').click();
  await button(recoveryPage.getByRole('row').filter({hasText:fixture.product_owner}), '选择此成员').click();
  const reason = '验收归档租户恢复所有权';
  await recoveryPage.getByLabel('操作原因').fill(reason);
  await button(recoveryPage, '核对并继续').click();
  const restored = recoveryPage.waitForResponse(r => r.request().method() === 'POST' && r.url().endsWith('/owner-recovery'));
  await button(recoveryPage.getByRole('dialog'), '恢复租户所有权').click();
  const response = await restored;
  assert.equal(response.status(), 200);
  const {audit_id} = await response.json();
  const platformLogin = await recoveryPage.request.post(new URL('/api/admin/auth/login', fixture.platform).href,
    {data: {email:fixture.account, password:readFileSync(fixture.password_file, 'utf8')}});
  assert.equal(platformLogin.status(), 200);
  const {tokens: {access_token}} = await platformLogin.json();
  const headers = {Authorization:'Bearer ' + access_token};
  const audit = await recoveryPage.request.get(new URL('/api/admin/access/audit-events/' + audit_id, fixture.platform).href,
    {headers: {...headers, 'X-Embedded-Idp-Tenant-Id':'reports'}});
  assert.equal(audit.status(), 200);
  assert.equal((await audit.json()).change.reason, reason);
  const tenant = await recoveryPage.request.get(new URL('/api/admin/tenants/reports', fixture.platform).href, {headers});
  assert.equal(tenant.status(), 200);
  assert.equal((await tenant.json()).status, 'archived');
  checks.push(stage);
}
try {
  if (process.argv[3] === 'branding') {
    stage = 'application_credentials';
    checks.push(...await checkApplicationCredentials(fixture,browser));
    stage = 'branding';
    checks.push(...await checkBranding(fixture,browser));
  } else {
    await checkAccountsAndGovernance();
  }
  assert.deepEqual(errors, []);
  console.log(JSON.stringify({status:'passed', checks}));
} catch (e) {
  // Browser diagnostics and raw messages can contain synthetic credentials.
  const location = e.stack?.match(/(check_v4_\w+\.mjs):(\d+):/);
  console.error(JSON.stringify({status:'failed', stage, completed:checks, failure:e.name, file:location?.[1],line:location?.[2],
    actual:Number.isInteger(e.actual) ? e.actual : undefined,expected:Number.isInteger(e.expected) ? e.expected : undefined,
    statuses, pageErrors:errors.length}));
  process.exitCode = 1;
} finally {
  await browser.close();
}
