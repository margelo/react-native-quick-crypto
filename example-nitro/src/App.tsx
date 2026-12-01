import { lazy, useMemo, useState } from 'react';
import { Platform } from 'nitro-ui-core';
import { Text, View } from 'nitro-ui-renderer';
import {
  createBottomTabNavigator,
  createStackNavigator,
  NavigationContainer,
  useNavigation,
  type StackNavigationProp,
  type TabBarSymbol,
} from 'nitro-ui-navigation';
import { useStressList } from '../../example/src/hooks/useStressList';
import {
  selectAllSuites,
  useTestsList,
} from '../../example/src/hooks/useTestsList';
import { useTestsRun } from '../../example/src/hooks/useTestsRun';
import type {
  RouteParams,
  SuiteResults,
  TestResult,
} from '../../example/src/types/Results';
import type { TestSuites } from '../../example/src/types/tests';
import {
  Button,
  Checkbox,
  colors,
  ResultItem,
  Screen,
  Scroll,
  TestItem,
} from './components';

// Benchmark modules build multi-MB fixtures at load; React Native's Metro defers them with
// inlineRequires, so load them only when the tab opens.
const Benchmarks = lazy(() =>
  import('./Benchmarks').then(m => ({ default: m.Benchmarks })),
);

type SuiteRoutes = { Suites: undefined; Details: RouteParams };

// ponytail: SF Symbols only; Android tabs show titles until we ship icon images.
const icon = (sfSymbol: TabBarSymbol['sfSymbol']) =>
  Platform.OS === 'ios' ? { sfSymbol } : undefined;

const Tab = createBottomTabNavigator<{
  Tests: undefined;
  Benchmarks: undefined;
  Stress: undefined;
}>();
const TestStack = createStackNavigator<SuiteRoutes>();
const StressStack = createStackNavigator<SuiteRoutes>();

function Footer({
  results,
  total,
  stats,
}: {
  results: SuiteResults<TestResult>;
  total: number;
  stats: { duration: number } | null;
}) {
  const sum = (type: TestResult['type']) =>
    Object.values(results).reduce(
      (n, s) => n + s.results.filter(r => r.type === type).length,
      0,
    );
  return (
    <TestItem
      isFooter
      description={stats ? `${stats.duration}ms` : ''}
      count={total}
      passCount={sum('correct')}
      failCount={sum('incorrect')}
    />
  );
}

function SuitesScreen({
  useList,
  stress,
}: {
  useList: () => [TestSuites, (d: string) => void, () => void, () => void];
  stress?: boolean;
}) {
  const navigation = useNavigation<StackNavigationProp<SuiteRoutes>>();
  const [suites, toggle, clearAll, checkAll] = useList();
  const [results, runTests, stats, running] = useTestsRun();
  const entries = useMemo(
    () =>
      Object.entries(suites).map(([name, suite]) => ({
        name,
        suite,
        count: Object.keys(suite.tests).length,
      })),
    [suites],
  );
  const total = entries.reduce((n, e) => n + e.count, 0);

  return (
    <Screen>
      <Scroll>
        {entries.map(({ name, suite, count }) => {
          const suiteResults = results[name]?.results ?? [];
          return (
            <TestItem
              key={name}
              description={name}
              value={suite.value}
              count={count}
              results={suiteResults}
              onToggle={toggle}
              onOpen={() =>
                navigation.push('Details', {
                  results: suiteResults,
                  suiteName: name,
                })
              }
            />
          );
        })}
      </Scroll>
      <Footer results={results} total={total} stats={stats} />
      {stats && !stress ? (
        <Text
          fontSize={10}
          layout={{ paddingHorizontal: 10, paddingVertical: 2 }}>
          {`E2E_RESULT status=${stats.failures === 0 ? 'passed' : 'failed'} suites=${stats.suites} failed_suites=${stats.failedSuites} tests=${stats.tests} failures=${stats.failures} duration_ms=${stats.duration}`}
        </Text>
      ) : null}
      <View
        layout={{
          flexDirection: 'row',
          justifyContent: 'space-around',
          paddingVertical: 12,
        }}>
        {stress ? (
          <>
            <Button title="Check All" onPress={checkAll} />
            <Button title="Clear All" onPress={clearAll} />
            <Button
              title="Run"
              color="green"
              onPress={() => void runTests(suites)}
            />
          </>
        ) : (
          <>
            <Button title="Clear" onPress={clearAll} disabled={running} />
            <Button
              title={running ? 'Running…' : 'Run Selected'}
              color="green"
              disabled={running}
              onPress={() => void runTests(suites)}
            />
            <Button
              title={running ? 'Running…' : 'Run All'}
              color="green"
              disabled={running}
              onPress={() => {
                checkAll();
                void runTests(selectAllSuites(suites));
              }}
            />
          </>
        )}
      </View>
    </Screen>
  );
}

function DetailsScreen({
  titlePrefix,
  route,
}: {
  titlePrefix: string;
  route: { params: RouteParams };
}) {
  const { results, suiteName } = route.params;
  const [showFailed, setShowFailed] = useState(true);
  const [showPassed, setShowPassed] = useState(true);
  const shown = results.filter(
    r =>
      r.type === 'grouping' || (r.type === 'correct' ? showPassed : showFailed),
  );
  return (
    <Screen>
      <Text
        textAlign="center"
        layout={{
          paddingVertical: 5,
        }}>{`${titlePrefix} Results for '${suiteName}' Suite`}</Text>
      <View
        layout={{
          flexDirection: 'row',
          justifyContent: 'space-evenly',
          paddingBottom: 5,
        }}>
        <View layout={{ flexDirection: 'row', alignItems: 'center' }}>
          <Checkbox
            checked={showFailed}
            onToggle={() => setShowFailed(!showFailed)}
            color={colors.red}
          />
          <Text>Show Failed</Text>
        </View>
        <View layout={{ flexDirection: 'row', alignItems: 'center' }}>
          <Checkbox
            checked={showPassed}
            onToggle={() => setShowPassed(!showPassed)}
            color={colors.green}
          />
          <Text>Show Passed</Text>
        </View>
      </View>
      <Scroll>
        {shown.map((r, i) => (
          <ResultItem key={i} result={r} />
        ))}
      </Scroll>
    </Screen>
  );
}

const TestSuitesScreen = () => <SuitesScreen useList={useTestsList} />;
const StressSuitesScreen = () => (
  <SuitesScreen useList={useStressList} stress />
);
const TestDetails = ({ route }: { route: { params: RouteParams } }) => (
  <DetailsScreen titlePrefix="Test" route={route} />
);
const StressDetails = ({ route }: { route: { params: RouteParams } }) => (
  <DetailsScreen titlePrefix="Stress" route={route} />
);

function Tests() {
  return (
    <TestStack.Navigator>
      <TestStack.Screen
        name="Suites"
        component={TestSuitesScreen}
        options={{ title: 'Test Suites' }}
      />
      <TestStack.Screen
        name="Details"
        component={TestDetails}
        options={{ title: 'Test Details' }}
      />
    </TestStack.Navigator>
  );
}

function Stress() {
  return (
    <StressStack.Navigator>
      <StressStack.Screen
        name="Suites"
        component={StressSuitesScreen}
        options={{ title: 'Stress Suites' }}
      />
      <StressStack.Screen
        name="Details"
        component={StressDetails}
        options={{ title: 'Stress Details' }}
      />
    </StressStack.Navigator>
  );
}

export function App() {
  return (
    <NavigationContainer>
      <Tab.Navigator>
        <Tab.Screen
          name="Tests"
          component={Tests}
          options={{ tabBarIcon: icon('testtube.2') }}
        />
        <Tab.Screen
          name="Benchmarks"
          component={Benchmarks}
          options={{ tabBarIcon: icon('timer') }}
        />
        <Tab.Screen
          name="Stress"
          component={Stress}
          options={{ tabBarIcon: icon('repeat') }}
        />
      </Tab.Navigator>
    </NavigationContainer>
  );
}
