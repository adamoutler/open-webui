<script lang="ts">
	import { canUseApiKeys } from '$lib/utils/settings-access';
	import { toast } from 'svelte-sonner';
	import { onMount, getContext } from 'svelte';

	import { user, config } from '$lib/stores';
	import { updateUserProfile, getSessionUser } from '$lib/apis/auths';
	import { getUserVariables, updateUserBanner, updateUserVariables } from '$lib/apis/users';
	import { WEBUI_API_BASE_URL } from '$lib/constants';

	import ApiKeys from './Account/ApiKeys.svelte';
	import UpdatePassword from './Account/UpdatePassword.svelte';
	import Mfa from './Account/Mfa.svelte';
	import { generateInitialsImage, copyToClipboard } from '$lib/utils';
	import SensitiveInput from '$lib/components/common/SensitiveInput.svelte';
	import Textarea from '$lib/components/common/Textarea.svelte';
	import Modal from '$lib/components/common/Modal.svelte';
	import UserProfileBanner from './Account/UserProfileBanner.svelte';
	import UserProfileImage from './Account/UserProfileImage.svelte';
	import UserSettingField from './UserSettingField.svelte';
	import UserSettingRow from './UserSettingRow.svelte';
	import SettingsSelect from '$lib/components/common/SettingsSelect.svelte';
	import UserSettingSection from './UserSettingSection.svelte';

	const i18n = getContext('i18n');

	export let saveHandler: () => void | Promise<void>;

	let profileImageUrl = '';
	let savedBannerUrl: string | null = null;
	let bannerUrl: string | null = null;
	let bannerFile: File | null = null;
	let name = '';
	let bio = '';

	let _gender = '';
	let gender = '';
	let dateOfBirth = '';

	let showAPIKeys = false;
	let hasShownAPIKeys = false;

	$: if (showAPIKeys) hasShownAPIKeys = true;

	let JWTTokenCopied = false;

	let variableRows: { key: string; value: string }[] = [];
	let variableModalOpen = false;
	let variableFormIndex: number | null = null;
	let variableFormKey = '';
	let variableFormValue = '';

	const textareaClass =
		'w-full resize-y rounded-lg border border-base-100/50 bg-base-50/40 px-2 py-1.5 text-xs text-base-700 outline-hidden transition-colors placeholder:text-base-300 focus:border-blue-400 dark:border-base-0/[0.04] dark:bg-base-0/[0.03] dark:text-base-300 dark:placeholder:text-base-700 dark:focus:border-blue-500';
	const inputClass =
		'h-7 w-full rounded-lg border border-base-100/50 bg-base-50/40 px-2 text-xs text-base-700 outline-hidden transition-colors placeholder:text-base-300 focus:border-blue-400 dark:border-base-0/[0.04] dark:bg-base-0/[0.03] dark:text-base-300 dark:placeholder:text-base-700 dark:focus:border-blue-500';
	const variableValueClass =
		'w-full resize-none rounded-lg border border-base-100/50 bg-base-50/40 px-2 py-1.5 text-xs text-base-700 outline-hidden transition-colors placeholder:text-base-300 focus:border-blue-400 dark:border-base-0/[0.04] dark:bg-base-0/[0.03] dark:text-base-300 dark:placeholder:text-base-700 dark:focus:border-blue-500';
	const actionButtonClass =
		'text-xs text-base-500 transition-colors hover:text-base-900 dark:text-base-500 dark:hover:text-base-0';
	const variableRowClass = 'flex w-full items-center gap-1.5';
	const variableKeyRegex = /^[a-z][a-z0-9_]*$/;

	const setVariableRows = (variables = {}) => {
		variableRows = Object.entries(variables).map(([key, value]) => ({
			key,
			value: String(value ?? '')
		}));
	};

	const openVariableModal = (idx: number | null = null) => {
		const row = idx === null ? null : variableRows[idx];
		variableFormIndex = idx;
		variableFormKey = row?.key ?? '';
		variableFormValue = row?.value ?? '';
		variableModalOpen = true;
	};

	const removeVariable = (idx: number) => {
		variableRows = variableRows.filter((_, rowIdx) => rowIdx !== idx);
	};

	const saveVariableForm = () => {
		const key = variableFormKey.trim();

		if (!variableKeyRegex.test(key)) {
			toast.error($i18n.t('Variable keys must use lowercase snake case.'));
			return;
		}
		if (variableRows.some((row, idx) => idx !== variableFormIndex && row.key === key)) {
			toast.error($i18n.t('Variable keys must be unique.'));
			return;
		}

		const row = { key, value: variableFormValue ?? '' };
		variableRows =
			variableFormIndex === null
				? [...variableRows, row]
				: variableRows.map((current, idx) => (idx === variableFormIndex ? row : current));
		variableModalOpen = false;
	};

	const deleteVariableForm = () => {
		if (variableFormIndex !== null) {
			removeVariable(variableFormIndex);
		}
		variableModalOpen = false;
	};

	const getVariablesPayload = () => {
		const variables: Record<string, string> = {};
		for (const row of variableRows) {
			const key = row.key.trim();
			if (!key && !row.value) {
				continue;
			}
			if (!variableKeyRegex.test(key)) {
				throw $i18n.t('Variable keys must use lowercase snake case.');
			}
			if (Object.prototype.hasOwnProperty.call(variables, key)) {
				throw $i18n.t('Variable keys must be unique.');
			}
			variables[key] = row.value ?? '';
		}
		return variables;
	};

	const bannerSrc = (userId: string, url: string | null) =>
		url
			? `${WEBUI_API_BASE_URL}/users/${userId}/profile/banner?v=${encodeURIComponent(url)}`
			: null;

	const saveBanner = async () => {
		if (!bannerFile && bannerUrl === savedBannerUrl) return true;
		const res = await updateUserBanner(localStorage.token, bannerFile).catch((error) => {
			toast.error(`${error}`);
			return null;
		});
		if (!res) return false;
		savedBannerUrl = bannerUrl = bannerSrc($user?.id ?? '', res.profile_banner_image_url);
		bannerFile = null;
		return true;
	};

	const submitHandler = async () => {
		let variables: Record<string, string>;
		try {
			variables = getVariablesPayload();
		} catch (error) {
			toast.error(`${error}`);
			return false;
		}

		if (name !== $user?.name) {
			if (profileImageUrl === generateInitialsImage($user?.name) || profileImageUrl === '') {
				profileImageUrl = generateInitialsImage(name);
			}
		}

		const updatedUser = await updateUserProfile(localStorage.token, {
			name: name,
			profile_image_url: profileImageUrl,
			bio: bio ? bio : null,
			gender: gender ? gender : null,
			date_of_birth: dateOfBirth ? dateOfBirth : null
		}).catch((error) => {
			toast.error(`${error}`);
		});

		const bannerSaved = await saveBanner();

		const variablesRes = await updateUserVariables(localStorage.token, variables).catch((error) => {
			toast.error(`${error}`);
			return null;
		});

		if (updatedUser && bannerSaved && variablesRes) {
			setVariableRows(variablesRes.variables ?? {});
			// Get Session User Info
			const sessionUser = await getSessionUser(localStorage.token).catch((error) => {
				toast.error(`${error}`);
				return null;
			});

			await user.set(sessionUser);
			return true;
		}
		return false;
	};

	onMount(async () => {
		const user = await getSessionUser(localStorage.token).catch((error) => {
			toast.error(`${error}`);
			return null;
		});

		if (user) {
			name = user?.name ?? '';
			profileImageUrl = user?.profile_image_url ?? '';
			savedBannerUrl = bannerUrl = bannerSrc(user.id, user?.profile_banner_image_url ?? null);
			bio = user?.bio ?? '';

			gender = user?.gender ?? '';
			_gender = ['', 'male', 'female'].includes(gender) ? gender : 'custom';

			dateOfBirth = user?.date_of_birth ?? '';
		}

		const userVariables = await getUserVariables(localStorage.token).catch((error) => {
			toast.error(`${error}`);
			return null;
		});
		setVariableRows(userVariables?.variables ?? {});
	});
</script>

<form
	id="tab-account"
	class="flex h-full flex-col text-sm"
	on:submit|preventDefault={async () => {
		const res = await submitHandler();

		if (res) {
			saveHandler();
		}
	}}
>
	<div class="flex-1 min-h-0 w-full overflow-y-auto scrollbar-hover pr-1.5">
		<h2 class="mb-4 text-sm font-medium text-base-900 dark:text-base-0">
			{$i18n.t('settings.personal.account.title')}
		</h2>

		<UserSettingSection title={$i18n.t('settings.personal.account.sections.profile.title')} first>
			<UserProfileBanner bind:src={bannerUrl} bind:file={bannerFile}>
				<UserProfileImage
					bind:profileImageUrl
					user={$user}
					variant="account"
					displayName={$user?.name}
				/>
			</UserProfileBanner>

			<UserSettingField
				label={$i18n.t('settings.personal.account.name.label')}
				description={$i18n.t('settings.personal.account.name.description')}
			>
				<input
					class={inputClass}
					type="text"
					bind:value={name}
					aria-label={$i18n.t('settings.personal.account.name.label')}
					required
					placeholder={$i18n.t('Enter your name')}
				/>
			</UserSettingField>

			<UserSettingField
				label={$i18n.t('settings.personal.account.bio.label')}
				description={$i18n.t('settings.personal.account.bio.description')}
			>
				<Textarea
					className={textareaClass}
					minSize={60}
					bind:value={bio}
					ariaLabel={$i18n.t('settings.personal.account.bio.label')}
					placeholder={$i18n.t('Share your background and interests')}
				/>
			</UserSettingField>

			<UserSettingField
				label={$i18n.t('settings.personal.account.gender.label')}
				description={$i18n.t('settings.personal.account.gender.description')}
			>
				<SettingsSelect
					bind:value={_gender}
					className="w-full"
					ariaLabel={$i18n.t('settings.personal.account.gender.label')}
					on:change={() => {
						console.log(_gender);

						if (_gender === 'custom') {
							// Handle custom gender input
							gender = '';
						} else {
							gender = _gender;
						}
					}}
				>
					<option value="" selected>{$i18n.t('Prefer not to say')}</option>
					<option value="male">{$i18n.t('Male')}</option>
					<option value="female">{$i18n.t('Female')}</option>
					<option value="custom">{$i18n.t('Custom')}</option>
				</SettingsSelect>

				{#if _gender === 'custom'}
					<input
						class="mt-1 {inputClass}"
						type="text"
						required
						aria-label={$i18n.t('Custom Gender')}
						placeholder={$i18n.t('Enter your gender')}
						bind:value={gender}
					/>
				{/if}
			</UserSettingField>

			<UserSettingField
				label={$i18n.t('settings.personal.account.birthDate.label')}
				description={$i18n.t('settings.personal.account.birthDate.description')}
			>
				<input
					class="{inputClass} dark:scheme-dark"
					type="date"
					max={new Date().toISOString().slice(0, 10)}
					aria-label={$i18n.t('settings.personal.account.birthDate.label')}
					bind:value={dateOfBirth}
				/>
			</UserSettingField>
		</UserSettingSection>

		<section class="mt-4 w-full">
			<div
				class="mb-0.5 flex items-center justify-between gap-2 text-xs text-base-600 dark:text-base-400"
			>
				<div class="flex min-w-0 items-center gap-1.5">
					{$i18n.t('User Variables')}
					<span class="text-base-400 dark:text-base-600">{variableRows.length}</span>
				</div>
				<button class={actionButtonClass} type="button" on:click={() => openVariableModal()}>
					{$i18n.t('Add')}
				</button>
			</div>
			<div class="flex flex-col gap-1 py-1">
				{#each variableRows as row, idx}
					<div class={variableRowClass}>
						<div class="min-w-0 truncate font-mono text-xs text-base-700 dark:text-base-300">
							{row.key || $i18n.t('key_name')}
						</div>
						<div class="min-w-0 flex-1 truncate text-xs text-base-500 dark:text-base-500">
							{row.value || $i18n.t('Empty')}
						</div>
						<button class={actionButtonClass} type="button" on:click={() => openVariableModal(idx)}>
							{$i18n.t('Edit')}
						</button>
					</div>
				{/each}

				{#if variableRows.length === 0}
					<div class="text-xs text-base-400 dark:text-base-600">
						{$i18n.t('No user variables configured.')}
					</div>
				{/if}
			</div>

			<div class="text-[0.6875rem] text-base-400 dark:text-base-600">
				{$i18n.t('Use these in model system prompts as {{example}}.', {
					example: '{{user.variables.key_name}}'
				})}
			</div>
		</section>

		{#if $config?.features.enable_login_form && $config?.features.enable_password_change_form}
			<UserSettingSection title={$i18n.t('settings.personal.account.sections.password.title')}>
				<UpdatePassword />
			</UserSettingSection>
		{/if}

		<Mfa />

		{#if canUseApiKeys({ user: $user, config: $config })}
			<UserSettingSection title={$i18n.t('settings.personal.account.sections.apiKeys.title')}>
				<UserSettingRow
					let:labelId
					description={$i18n.t('settings.personal.account.secrets.description')}
				>
					<span slot="label">{$i18n.t('settings.personal.account.secrets.label')}</span>
					<button
						id={`${labelId}-control`}
						class={actionButtonClass}
						type="button"
						on:click={() => {
							showAPIKeys = !showAPIKeys;
						}}>{showAPIKeys ? $i18n.t('Hide') : $i18n.t('Show')}</button
					>
				</UserSettingRow>

				{#if hasShownAPIKeys}
					<div class={showAPIKeys ? 'flex flex-col gap-2.5' : 'hidden'}>
						{#if $user?.role === 'admin'}
							<UserSettingField
								label={$i18n.t('settings.personal.account.jwtToken.label')}
								description={$i18n.t('settings.personal.account.jwtToken.description')}
							>
								<div class="flex">
									<SensitiveInput
										variant="settings"
										placeholder={$i18n.t('settings.personal.account.jwtToken.label')}
										value={localStorage.token}
										readOnly={true}
									/>

									<button
										type="button"
										class="ml-1.5 rounded-sm px-1.5 py-1 text-base-500 transition hover:text-base-700 dark:hover:text-base-300"
										aria-label={$i18n.t('Copy Token')}
										on:click={() => {
											copyToClipboard(localStorage.token);
											JWTTokenCopied = true;
											setTimeout(() => {
												JWTTokenCopied = false;
											}, 2000);
										}}
									>
										{#if JWTTokenCopied}
											<svg
												xmlns="http://www.w3.org/2000/svg"
												viewBox="0 0 20 20"
												fill="currentColor"
												class="w-4 h-4"
											>
												<path
													fill-rule="evenodd"
													d="M16.704 4.153a.75.75 0 01.143 1.052l-8 10.5a.75.75 0 01-1.127.075l-4.5-4.5a.75.75 0 011.06-1.06l3.894 3.893 7.48-9.817a.75.75 0 011.05-.143z"
													clip-rule="evenodd"
												/>
											</svg>
										{:else}
											<svg
												xmlns="http://www.w3.org/2000/svg"
												viewBox="0 0 16 16"
												fill="currentColor"
												class="w-4 h-4"
											>
												<path
													fill-rule="evenodd"
													d="M11.986 3H12a2 2 0 0 1 2 2v6a2 2 0 0 1-1.5 1.937V7A2.5 2.5 0 0 0 10 4.5H4.063A2 2 0 0 1 6 3h.014A2.25 2.25 0 0 1 8.25 1h1.5a2.25 2.25 0 0 1 2.236 2ZM10.5 4v-.75a.75.75 0 0 0-.75-.75h-1.5a.75.75 0 0 0-.75.75V4h3Z"
													clip-rule="evenodd"
												/>
												<path
													fill-rule="evenodd"
													d="M3 6a1 1 0 0 0-1 1v7a1 1 0 0 0 1 1h7a1 1 0 0 0 1-1V7a1 1 0 0 0-1-1H3Zm1.75 2.5a.75.75 0 0 0 0 1.5h3.5a.75.75 0 0 0 0-1.5h-3.5ZM4 11.75a.75.75 0 0 1 .75-.75h3.5a.75.75 0 0 1 0 1.5h-3.5a.75.75 0 0 1-.75-.75Z"
													clip-rule="evenodd"
												/>
											</svg>
										{/if}
									</button>
								</div>
							</UserSettingField>
						{/if}

						<ApiKeys />
					</div>
				{/if}
			</UserSettingSection>
		{/if}
	</div>

	<div class="shrink-0 flex w-full justify-end pt-3 text-sm font-normal">
		<button
			class="flex h-7 shrink-0 items-center justify-center gap-1.5 rounded-lg bg-base-900 px-2.5 text-xs font-normal text-base-0 transition hover:bg-base-1000 disabled:opacity-60 dark:bg-base-100 dark:text-base-900 dark:hover:bg-base-0"
			type="submit"
		>
			{$i18n.t('Save')}
		</button>
	</div>
</form>

<form id="api-keys-draft-form" class="hidden" aria-hidden="true" on:submit|preventDefault></form>

<Modal
	ariaLabel={variableFormIndex === null
		? $i18n.t('Add User Variable')
		: $i18n.t('Edit User Variable')}
	size="sm"
	bind:show={variableModalOpen}
>
	<form class="p-4" on:submit|preventDefault={saveVariableForm}>
		<h2 class="mb-3 text-sm font-medium text-base-900 dark:text-base-0">
			{variableFormIndex === null ? $i18n.t('Add User Variable') : $i18n.t('Edit User Variable')}
		</h2>

		<div class="mb-1 text-[0.625rem] text-base-400 dark:text-base-600">
			{$i18n.t('Key')}
		</div>
		<input
			class={inputClass}
			type="text"
			bind:value={variableFormKey}
			aria-label={$i18n.t('Variable key')}
			placeholder={$i18n.t('key_name')}
			autocomplete="off"
			spellcheck="false"
		/>

		<div class="mb-1 mt-3 text-[0.625rem] text-base-400 dark:text-base-600">
			{$i18n.t('Value')}
		</div>
		<Textarea
			className={variableValueClass}
			rows="6"
			minSize={132}
			bind:value={variableFormValue}
			ariaLabel={$i18n.t('Variable value')}
			placeholder={$i18n.t('Value')}
		/>

		<div class="mt-4 flex items-center justify-between gap-2">
			<div>
				{#if variableFormIndex !== null}
					<button
						class="text-xs text-base-500 transition-colors hover:text-base-900 dark:text-base-500 dark:hover:text-base-0"
						type="button"
						on:click={deleteVariableForm}
					>
						{$i18n.t('Delete')}
					</button>
				{/if}
			</div>

			<div class="flex items-center gap-3">
				<button
					class="text-xs text-base-500 transition-colors hover:text-base-900 dark:text-base-500 dark:hover:text-base-0"
					type="button"
					on:click={() => {
						variableModalOpen = false;
					}}
				>
					{$i18n.t('Cancel')}
				</button>
				<button
					class="flex h-7 shrink-0 items-center justify-center gap-1.5 rounded-lg bg-base-900 px-2.5 text-xs font-normal text-base-0 transition hover:bg-base-1000 disabled:opacity-60 dark:bg-base-100 dark:text-base-900 dark:hover:bg-base-0"
					type="submit"
				>
					{$i18n.t('Done')}
				</button>
			</div>
		</div>
	</form>
</Modal>
