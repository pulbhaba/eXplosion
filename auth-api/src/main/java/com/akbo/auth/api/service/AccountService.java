package com.akbo.auth.api.service;

import com.akbo.auth.dto.AccountDto;
import com.akbo.auth.dto.AccountPasswordChangeDto;
import com.akbo.auth.dto.AccountUpdateDto;

/** Self-service operations on the signed-in account. */
public interface AccountService {

    AccountDto getAccount(final String username);

    AccountDto updateAccount(final String username, final AccountUpdateDto update);

    /**
     * Replaces the password after checking the current one, then removes every stored OAuth2
     * authorization of the account so its refresh tokens stop working. Access tokens already issued
     * stay valid until they expire.
     */
    void changePassword(final String username, final AccountPasswordChangeDto request);
}
