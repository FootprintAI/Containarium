import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import AppsView from './AppsView';

const noop = vi.fn(async () => {});

describe('AppsView', () => {
  // #4777: the command must work as printed once the server URL and user name
  // are filled in (internal/cmd holds the same check for `hosting setup`).
  it('shows a runnable app deploy command when there are no apps', () => {
    render(
      <AppsView
        apps={[]}
        isLoading={false}
        onStopApp={noop}
        onStartApp={noop}
        onRestartApp={noop}
        onDeleteApp={noop}
        onRefresh={noop}
      />,
    );

    expect(
      screen.getByText('containarium app deploy myapp --source . --port 3000 --http --server <url> --user <username>'),
    ).toBeInTheDocument();
    expect(screen.getByText(/running box exists/i)).toBeInTheDocument();
    expect(screen.getByText(/CONTAINARIUM_TOKEN/)).toBeInTheDocument();
    expect(
      screen.getByText(/containarium token generate --username <username> --secret-file/),
    ).toBeInTheDocument();
  });
});
