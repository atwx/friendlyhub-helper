<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Task;

use Atwx\FriendlyHub\Security\MemberLinker;
use SilverStripe\Dev\BuildTask;
use SilverStripe\PolyExecution\PolyOutput;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;

/**
 * Links existing members to friendlyhub by a list exported there (tasks:friendlyhub-identities). Only shows what it
 * would do unless --apply is given.
 */
class LinkMembersTask extends BuildTask
{
    private static bool $can_run_in_browser = false;

    protected static string $commandName = 'friendlyhub-link-members';

    protected string $title = 'Link existing members to friendlyhub';

    protected static string $description = 'Links members by a list "email;sub" from friendlyhub; a dry run without --apply.';

    public function getOptions(): array
    {
        return [
            new InputOption('file', null, InputOption::VALUE_REQUIRED, 'The list; "-" reads standard input', '-'),
            new InputOption('apply', null, InputOption::VALUE_NONE, 'Write the links'),
        ];
    }

    protected function execute(InputInterface $input, PolyOutput $output): int
    {
        $file = (string) $input->getOption('file');
        $list = $file === '-' ? stream_get_contents(STDIN) : (is_readable($file) ? file_get_contents($file) : false);
        if (!is_string($list) || trim($list) === '') {
            $output->writeln('No list to read.');
            return Command::FAILURE;
        }
        $linker = MemberLinker::singleton();
        $plan = $linker->plan($list);
        $counts = [];
        foreach ($plan as $row) {
            $counts[$row['status']] = ($counts[$row['status']] ?? 0) + 1;
            $output->writeln(sprintf(
                '%-8s %s%s%s%s',
                $row['status'],
                $row['email'],
                $row['member'] ? ' -> #' . $row['member']->ID . ' ' . $row['member']->getName() : '',
                $row['admin'] ? ' [ADMIN]' : '',
                $row['note'] !== '' ? ' (' . $row['note'] . ')' : ''
            ));
        }
        ksort($counts);
        $output->writeln(implode(', ', array_map(fn ($status, $n) => "$n $status", array_keys($counts), $counts)));
        if ($input->getOption('apply')) {
            $output->writeln($linker->apply($plan) . ' member(s) linked.');
        } else {
            $output->writeln('Nothing written. Run again with --apply to link those marked "link".');
        }
        return Command::SUCCESS;
    }
}
