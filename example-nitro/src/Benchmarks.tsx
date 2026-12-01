import { useEffect, useState } from 'react';
import { Text, View } from 'nitro-ui-renderer';
import {
  createStackNavigator,
  useNavigation,
  type StackNavigationProp,
} from 'nitro-ui-navigation';
import type { BenchmarkSuite } from '../../example/src/benchmarks/benchmarks';
import {
  calculateTimes,
  formatNumber,
} from '../../example/src/benchmarks/utils';
import { useBenchmarks } from '../../example/src/hooks/useBenchmarks';
import type { BenchmarkResult } from '../../example/src/types/benchmarks';
import {
  Button,
  Checkbox,
  colors,
  row,
  rowStyle,
  Screen,
  Scroll,
  useTap,
} from './components';

type BenchRoutes = {
  Suites: undefined;
  Details: { results: BenchmarkResult[]; name: string };
};
const BenchStack = createStackNavigator<BenchRoutes>();

function BenchmarkItem({
  suite,
  toggle,
  bumpRunCurrent,
  onOpen,
}: {
  suite: BenchmarkSuite;
  toggle: () => void;
  bumpRunCurrent: () => void;
  onOpen: () => void;
}) {
  const [running, setRunning] = useState(false);
  useEffect(() => setRunning(suite.state === 'running'), [suite.state]);
  useEffect(() => {
    if (!running) return;
    void suite.run().then(() => {
      setRunning(false);
      bumpRunCurrent();
    });
  }, [running]);

  const usTput = suite.results.reduce(
    (acc, r) => acc + (r.us?.throughput?.mean || 0),
    0,
  );
  const themTput = suite.results.reduce(
    (acc, r) => acc + (r.them?.throughput?.mean || 0),
    0,
  );
  const timesColor = usTput > themTput ? colors.green : colors.red;
  return (
    <View layout={row} style={rowStyle}>
      {running ? (
        <Text fontSize={20} layout={{ paddingHorizontal: 4 }}>
          ⏳
        </Text>
      ) : (
        <Checkbox checked={suite.enabled} onToggle={toggle} />
      )}
      <View
        layout={{ flex: 1, flexDirection: 'row' }}
        gestureRecognizers={useTap(onOpen)}>
        <Text fontSize={12} numberOfLines={1} layout={{ flex: 3 }}>
          {suite.name}
        </Text>
        <Text
          fontSize={12}
          fontWeight="bold"
          textAlign="end"
          color={timesColor}
          layout={{ flex: 1 }}>
          {formatNumber(calculateTimes(usTput, themTput), 2, 'x')}
        </Text>
        <Text
          fontSize={12}
          fontWeight="bold"
          textAlign="end"
          layout={{ flex: 1 }}>
          {String(suite.benchmarks.length)}
        </Text>
      </View>
    </View>
  );
}

const value = { minWidth: 60 } as const;

function BenchmarkResultHeader() {
  return (
    <View layout={{ flexDirection: 'row', padding: 4 }}>
      <Text fontSize={10} layout={{ flex: 3 }}>
        {' '}
      </Text>
      {['times', 'rnqc', 'challenger'].map(l => (
        <Text
          key={l}
          fontSize={8}
          fontWeight="bold"
          textAlign="center"
          layout={value}>
          {l}
        </Text>
      ))}
    </View>
  );
}

function Sub({
  label,
  children,
  color,
}: {
  label: string;
  children: string;
  color?: string;
}) {
  return (
    <View
      layout={{ flexDirection: 'row', paddingHorizontal: 4, paddingTop: 8 }}>
      <Text fontSize={8} fontWeight="bold" layout={{ flex: 1, marginRight: 5 }}>
        {label}
      </Text>
      <Text fontSize={8} color={color} layout={{ flex: 2 }}>
        {children}
      </Text>
    </View>
  );
}

function BenchmarkResultItem({ result }: { result: BenchmarkResult }) {
  const title = (
    <Text
      fontSize={10}
      fontWeight="bold"
      layout={{ paddingHorizontal: 4, paddingTop: 8 }}>
      {result.benchName ?? ''}
    </Text>
  );
  const usErr = result.us?.error !== undefined;
  const themErr = result.them?.error !== undefined;
  if (usErr || themErr) {
    const msg = [
      usErr && 'rnqc failed',
      themErr && `${result.challenger} failed`,
    ]
      .filter(Boolean)
      .join(' / ');
    return (
      <View>
        {title}
        <Sub label="error" color={colors.red}>
          {msg}
        </Sub>
      </View>
    );
  }
  const compare = result.them !== undefined;
  return (
    <View>
      {title}
      {(['throughput', 'latency'] as const).map(key => {
        const us = result.us![key].mean;
        const them = compare ? result.them![key].mean : 0;
        const better = key === 'throughput' ? us > them : us < them;
        const places = key === 'throughput' ? 2 : 3;
        return (
          <View key={key} layout={{ flexDirection: 'row', padding: 4 }}>
            <Text fontSize={12} layout={{ paddingRight: 5 }}>
              {better ? '🐇' : '🐢'}
            </Text>
            <Text
              fontSize={10}
              layout={{
                flex: 3,
              }}>{`${key} ${key === 'throughput' ? '(ops/s)' : '(ms)'}`}</Text>
            {compare && (
              <Text
                fontSize={10}
                fontWeight="bold"
                textAlign="end"
                color={better ? colors.green : colors.red}
                layout={value}>
                {formatNumber(calculateTimes(us, them), 2, 'x')}
              </Text>
            )}
            <Text fontSize={10} textAlign="end" layout={value}>
              {formatNumber(us, places, '')}
            </Text>
            {compare && (
              <Text fontSize={10} textAlign="end" layout={value}>
                {formatNumber(them, places, '')}
              </Text>
            )}
          </View>
        );
      })}
      <Sub label="challenger">{result.challenger ?? ''}</Sub>
      {result.notes ? <Sub label="notes">{result.notes}</Sub> : null}
    </View>
  );
}

function BenchmarkSuitesScreen() {
  const navigation = useNavigation<StackNavigationProp<BenchRoutes>>();
  const [suites, toggle, checkAll, clearAll, runBenchmarks, bumpRunCurrent] =
    useBenchmarks();
  const total = suites.reduce((n, s) => n + s.benchmarks.length, 0);
  return (
    <Screen>
      <Scroll>
        {suites.map(suite => (
          <BenchmarkItem
            key={suite.name}
            suite={suite}
            toggle={() => toggle(suite.name)}
            bumpRunCurrent={bumpRunCurrent}
            onOpen={() =>
              navigation.push('Details', {
                results: suite.results,
                name: suite.name,
              })
            }
          />
        ))}
      </Scroll>
      <Text
        fontSize={12}
        fontWeight="bold"
        textAlign="end"
        layout={{ paddingRight: 9 }}>
        {String(total)}
      </Text>
      <View
        layout={{
          flexDirection: 'row',
          justifyContent: 'space-around',
          paddingVertical: 12,
        }}>
        <Button title="Check All" onPress={checkAll} />
        <Button title="Clear All" onPress={clearAll} />
        <Button title="Run" color="green" onPress={runBenchmarks} />
      </View>
    </Screen>
  );
}

function BenchmarkDetailsScreen({
  route,
}: {
  route: { params: BenchRoutes['Details'] };
}) {
  const { results, name } = route.params;
  return (
    <Screen>
      <Text
        textAlign="center"
        layout={{
          paddingVertical: 5,
        }}>{`Benchmark Results for '${name}' Suite`}</Text>
      <BenchmarkResultHeader />
      <Scroll>
        {results.map((r, i) => (
          <BenchmarkResultItem key={i} result={r} />
        ))}
      </Scroll>
    </Screen>
  );
}

export function Benchmarks() {
  return (
    <BenchStack.Navigator>
      <BenchStack.Screen
        name="Suites"
        component={BenchmarkSuitesScreen}
        options={{ title: 'Benchmark Suites' }}
      />
      <BenchStack.Screen
        name="Details"
        component={BenchmarkDetailsScreen}
        options={{ title: 'Benchmark Details' }}
      />
    </BenchStack.Navigator>
  );
}
